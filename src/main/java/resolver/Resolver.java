package resolver;

import org.xbill.DNS.*;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import org.xbill.DNS.Record;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class Resolver {

    private static final String[] ROOT_SERVERS = {
            "198.41.0.4",
            "170.247.170.2",
            "192.33.4.12",
            "199.7.91.13",
            "192.203.230.10",
            "192.5.5.241",
            "192.112.36.4",
            "198.97.190.53",
            "192.36.148.17",
            "192.58.128.30",
            "193.0.14.129",
            "199.7.83.42",
            "202.12.27.33"
    };

    private static final Duration QUERY_TIMEOUT = Duration.ofSeconds(2);

    private static final Cache<String, String> addressCache =
            Caffeine.newBuilder()
                    .maximumSize(2048)
                    .expireAfterWrite(Duration.ofSeconds(300))
                    .build();

    private static final Cache<Name, String[]> tldCache =
            Caffeine.newBuilder()
                    .maximumSize(1500)
                    .expireAfterWrite(Duration.ofSeconds(360))
                    .build();

    private static final int MAX_DEPTH = 8;
    private static final int MAX_REFERRALS = 10;
    private static final int MAX_NAME_SERVER_LOOKUPS = 3;


    // Public entry point
    public static String resolve(String domain) {

        System.out.println("\nResolving: " + domain);

        // Shared across this entire resolution
        Set<String> failedServerIps = new HashSet<>();

        try {
            String result = resolve(domain, 0, failedServerIps);

            if (result != null) {
                return result;
            }

        } catch (Exception e) {
            System.out.println("Iterative resolution failed: " + e.getMessage());
        }

        System.out.println("Falling back to OS DNS.");

        String result = systemLookup(domain);

        if (result != null) {
            System.out.println("Resolved IP: " + result);
        }

        return result;
    }


    // Recursive entry used for CNAME and nameserver lookups
    private static String resolve(
            String domain,
            int depth,
            Set<String> failedServerIps
    ) throws Exception {

        if (depth > MAX_DEPTH) {
            throw new Exception("Maximum recursion depth reached.");
        }

        Name name = Name.fromString(domain, Name.root);
        String key = name.toString().toLowerCase();

        String cachedAddress = addressCache.getIfPresent(key);

        if (cachedAddress != null) {
            System.out.println("Cache Status: Hit");
            return cachedAddress;
        }

        System.out.println("Cache Status: Miss");

        String address = resolveIteratively(name, depth, failedServerIps);

        if (address != null) {
            addressCache.put(key, address);
        }

        return address;
    }


    // Iterative DNS resolution
    private static String resolveIteratively(
            Name name,
            int depth,
            Set<String> failedServerIps
    ) throws Exception {

        Message query = buildQuery(name);

        String[] servers = startingServers(name);

        boolean firstHop = true;
        boolean rootReferral = servers == ROOT_SERVERS;

        for (int hop = 0; hop < MAX_REFERRALS; hop++) {

            if (firstHop) {
                if (servers == ROOT_SERVERS) {
                    printServers("Root", servers);
                } else {
                    printServers("TLD: cached", servers);
                }
                firstHop = false;
            }

            Message reply = queryFirstAvailable(
                    servers, query, failedServerIps
            );

            if (reply == null) {
                throw new Exception("No DNS server responded.");
            }

            int rcode = reply.getRcode();

            if (rcode == Rcode.NXDOMAIN) {
                return null;
            }

            if (rcode != Rcode.NOERROR) {
                throw new Exception("DNS error: " + Rcode.string(rcode));
            }

            // Check for A record
            String address = findAddress(reply);

            if (address != null) {
                return address;
            }

            // Check for CNAME
            CNAMERecord alias = findAlias(reply);

            if (alias != null) {
                return resolve(
                        alias.getTarget().toString(),
                        depth + 1,
                        failedServerIps
                );
            }

            // Process NS referral
            List<NSRecord> referrals = findReferral(reply);

            if (referrals.isEmpty()) {
                throw new Exception("No answer or NS referral found.");
            }

            Name zone = referrals.get(0).getName();

            if (!name.subdomain(zone)) {
                throw new Exception("Invalid DNS referral: " + zone);
            }

            // Extract glue addresses
            String[] nextServers = glueAddresses(reply, referrals);

            // Resolve nameserver hostnames if glue is unavailable
            if (nextServers.length == 0) {
                nextServers = lookUpNameServers(
                        referrals, depth + 1, failedServerIps
                );
            }

            if (nextServers.length == 0) {
                throw new Exception("Could not resolve authoritative nameservers.");
            }

            if (rootReferral) {
                printServers("TLD", nextServers);

                if (zone.labels() == 2) {
                    tldCache.put(zone, nextServers);
                }

                rootReferral = false;
            } else {
                printServers("Authoritative", nextServers);
            }

            servers = nextServers;
        }

        throw new Exception("Maximum DNS referral limit reached.");
    }


    // Select starting DNS servers
    private static String[] startingServers(Name name) {

        if (name.labels() <= 2) {
            return ROOT_SERVERS;
        }

        Name tld = new Name(name, name.labels() - 2);

        String[] cachedServers = tldCache.getIfPresent(tld);

        if (cachedServers != null) {
            return cachedServers;
        }

        return ROOT_SERVERS;
    }


    // Print server arrays
    private static void printServers(String label, String[] servers) {
        System.out.println(label + ": " + Arrays.toString(servers));
    }


    // Build DNS query
    private static Message buildQuery(Name name) throws Exception {

        Record record = Record.newRecord(name, Type.A, DClass.IN);

        Message query = Message.newQuery(record);

        query.getHeader().unsetFlag(Flags.RD);

        return query;
    }


    // Query servers until one responds successfully
    private static Message queryFirstAvailable(
            String[] servers,
            Message query,
            Set<String> failedServerIps
    ) {

        for (String server : servers) {

            // Skip IPs that already failed during this resolution
            if (failedServerIps.contains(server)) {
                continue;
            }

            try {
                SimpleResolver resolver = new SimpleResolver(server);
                resolver.setTimeout(QUERY_TIMEOUT);

                Message reply = resolver.send(query);

                if (reply.getHeader().getID() != query.getHeader().getID()) {
                    continue;
                }

                int rcode = reply.getRcode();

                if (rcode == Rcode.NOERROR || rcode == Rcode.NXDOMAIN) {
                    return reply;
                }

            } catch (Exception e) {
                failedServerIps.add(server);
            }
        }

        return null;
    }


    // Find A record
    private static String findAddress(Message reply) {

        Record[] answers = reply.getSectionArray(Section.ANSWER);

        for (Record record : answers) {
            if (record instanceof ARecord aRecord) {
                return aRecord.getAddress().getHostAddress();
            }
        }

        return null;
    }


    // Find CNAME record
    private static CNAMERecord findAlias(Message reply) {

        Record[] answers = reply.getSectionArray(Section.ANSWER);

        for (Record record : answers) {
            if (record instanceof CNAMERecord cnameRecord) {
                return cnameRecord;
            }
        }

        return null;
    }


    // Find NS referrals
    private static List<NSRecord> findReferral(Message reply) {

        List<NSRecord> referrals = new ArrayList<>();

        Record[] authority = reply.getSectionArray(Section.AUTHORITY);

        for (Record record : authority) {
            if (record instanceof NSRecord nsRecord) {
                referrals.add(nsRecord);
            }
        }

        return referrals;
    }


    // Extract glue addresses
    private static String[] glueAddresses(
            Message reply,
            List<NSRecord> referrals
    ) {

        List<String> addresses = new ArrayList<>();

        Record[] additional = reply.getSectionArray(Section.ADDITIONAL);

        for (NSRecord nsRecord : referrals) {

            Name target = nsRecord.getTarget();

            for (Record record : additional) {

                if (record.getName().equals(target)
                        && record instanceof ARecord aRecord) {

                    String ip = aRecord.getAddress().getHostAddress();

                    if (!addresses.contains(ip)) {
                        addresses.add(ip);
                    }
                }
            }
        }

        return addresses.toArray(new String[0]);
    }


    // Resolve nameserver hostnames when glue is unavailable
    private static String[] lookUpNameServers(
            List<NSRecord> referrals,
            int depth,
            Set<String> failedServerIps
    ) {

        List<String> addresses = new ArrayList<>();
        int count = 0;

        for (NSRecord nsRecord : referrals) {

            if (count >= MAX_NAME_SERVER_LOOKUPS) {
                break;
            }

            count++;

            try {
                String hostname = nsRecord.getTarget().toString();

                String address = resolve(
                        hostname, depth, failedServerIps
                );

                if (address != null && !addresses.contains(address)) {
                    addresses.add(address);
                }

            } catch (Exception e) {
                // Continue with the next nameserver
            }
        }

        return addresses.toArray(new String[0]);
    }


    // OS DNS fallback
    private static String systemLookup(String domain) {

        try {
            InetAddress[] addresses = InetAddress.getAllByName(domain);

            if (addresses.length > 0) {
                return addresses[0].getHostAddress();
            }

        } catch (UnknownHostException e) {
            System.out.println("OS DNS lookup failed: " + e.getMessage());
        }

        return null;
    }
}