package resolver;

import cache.Answer;
import cache.DnsCache;
import org.xbill.DNS.*;
import org.xbill.DNS.Record;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

public class DnsResolver {

    private final DnsCache cache = new DnsCache();
    private final DnsClient client = new DnsClient();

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

    private static final int MAX_DEPTH = 8;
    private static final int MAX_REFERRALS = 10;
    private static final int MAX_NAME_SERVER_LOOKUPS = 3;


    // Main entry point: returns only the IP, so DnsServer is unchanged
    public String resolve(String domain) {

        System.out.println("\nResolving: " + domain);

        // Thread-safe set because DNS queries run concurrently
        Set<String> failedServerIps = ConcurrentHashMap.newKeySet();

        String result;

        try {
            Answer answer = resolve(domain, 0, failedServerIps);
            result = (answer != null) ? answer.ip() : null;

        } catch (Exception e) {
            System.out.println("Iterative resolution failed: "
                    + e.getMessage());
            result = null;
        }

        if (result == null) {
            System.out.println("Using OS DNS fallback...");
            result = systemLookup(domain);
        }

        if (result != null) {
            System.out.println("Resolved IP: " + result);
        } else {
            System.out.println("Resolution failed.");
        }

        return result;
    }


    // Internal resolution with caching
    private Answer resolve(
            String domain,
            int depth,
            Set<String> failedServerIps
    ) throws Exception {

        if (depth > MAX_DEPTH) {
            throw new Exception("Maximum depth reached.");
        }

        Name name = Name.fromString(domain, Name.root);
        String key = name.toString().toLowerCase();

        Answer cachedAnswer = cache.getAddress(key);

        if (cachedAnswer != null) {
            System.out.println("Cache Status: Hit");
            return cachedAnswer;
        }

        System.out.println("Cache Status: Miss");

        Answer answer = resolveIteratively(name, depth, failedServerIps);

        if (answer != null) {
            cache.putAddress(key, answer);
        }

        return answer;
    }


    // Start iterative resolution
    private Answer resolveIteratively(
            Name name,
            int depth,
            Set<String> failedServerIps
    ) throws Exception {

        Message query = client.buildQuery(name);

        String[] servers = startingServers(name);

        boolean rootReferral = servers == ROOT_SERVERS;

        if (rootReferral) {
            printServers("Root", servers);
        } else {
            printServers("TLD: cached", servers);
        }

        return followReferral(
                name, query, servers, depth, 0,
                rootReferral, failedServerIps
        );
    }


    // Follow DNS referrals
    private Answer followReferral(
            Name name,
            Message query,
            String[] servers,
            int depth,
            int hop,
            boolean rootReferral,
            Set<String> failedServerIps
    ) throws Exception {

        if (hop >= MAX_REFERRALS) {
            throw new Exception("Maximum referral limit reached.");
        }

        Message reply = client.queryFirstAvailable(
                servers, query, failedServerIps
        );

        if (reply == null) {
            throw new Exception("No usable DNS response.");
        }

        // NXDOMAIN means the domain does not exist.
        if (reply.getRcode() == Rcode.NXDOMAIN) {
            return null;
        }

        // Check for an A record.
        Answer answer = findAddress(reply);

        if (answer != null) {
            return answer;
        }

        // Check for a CNAME.
        CNAMERecord alias = findAlias(reply);

        if (alias != null) {
            Answer target = resolve(
                    alias.getTarget().toString(),
                    depth + 1,
                    failedServerIps
            );

            if (target == null) {
                return null;
            }

            return new Answer(target.ip(),
                    Math.min(alias.getTTL(), target.ttl()));
        }

        // Extract the next nameserver referral.
        List<NSRecord> referrals = findReferral(reply);

        if (referrals.isEmpty()) {
            throw new Exception("No answer or referral.");
        }

        Name zone = referrals.get(0).getName();

        if (!name.subdomain(zone)) {
            throw new Exception("Invalid referral: " + zone);
        }

        // First try glue addresses.
        String[] nextServers = glueAddresses(reply, referrals);

        // Resolve nameserver hostnames if glue is unavailable.
        if (nextServers.length == 0) {
            nextServers = lookUpNameServers(
                    referrals, depth + 1, failedServerIps
            );
        }

        if (nextServers.length == 0) {
            throw new Exception("No usable nameserver IPs.");
        }

        // Cache the TLD referral obtained from root.
        if (rootReferral) {
            printServers("TLD", nextServers);

            if (zone.labels() == 2) {
                cache.putTldServers(zone, nextServers);
            }
        } else {
            printServers("Authoritative", nextServers);
        }

        return followReferral(
                name, query, nextServers, depth, hop + 1,
                false, failedServerIps
        );
    }


    // Select starting servers
    private String[] startingServers(Name name) {

        if (name.labels() <= 2) {
            return ROOT_SERVERS;
        }

        Name tld = new Name(name, name.labels() - 2);

        String[] cachedServers = cache.getTldServers(tld);

        if (cachedServers != null) {
            return cachedServers;
        }

        return ROOT_SERVERS;
    }


    // Find A record, keeping the smallest TTL in the answer chain
    private Answer findAddress(Message reply) {

        long ttl = Long.MAX_VALUE;

        for (Record record : reply.getSectionArray(Section.ANSWER)) {

            if (record instanceof CNAMERecord cnameRecord) {
                ttl = Math.min(ttl, cnameRecord.getTTL());
            }

            if (record instanceof ARecord aRecord) {
                return new Answer(
                        aRecord.getAddress().getHostAddress(),
                        Math.min(ttl, aRecord.getTTL())
                );
            }
        }

        return null;
    }


    // Find CNAME
    private CNAMERecord findAlias(Message reply) {

        for (Record record : reply.getSectionArray(Section.ANSWER)) {

            if (record instanceof CNAMERecord cnameRecord) {
                return cnameRecord;
            }
        }

        return null;
    }


    // Find NS referrals
    private List<NSRecord> findReferral(Message reply) {

        List<NSRecord> referrals = new ArrayList<>();

        for (Record record : reply.getSectionArray(Section.AUTHORITY)) {

            if (record instanceof NSRecord nsRecord) {
                referrals.add(nsRecord);
            }
        }

        return referrals;
    }


    // Extract glue addresses
    private String[] glueAddresses(
            Message reply,
            List<NSRecord> referrals
    ) {

        List<String> addresses = new ArrayList<>();

        for (NSRecord nsRecord : referrals) {

            Name target = nsRecord.getTarget();

            for (Record record : reply.getSectionArray(Section.ADDITIONAL)) {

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
    private String[] lookUpNameServers(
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

                Answer answer = resolve(hostname, depth, failedServerIps);

                if (answer != null && !addresses.contains(answer.ip())) {
                    addresses.add(answer.ip());
                }

            } catch (Exception e) {
                // Try the next nameserver hostname
            }
        }

        return addresses.toArray(new String[0]);
    }


    // OS DNS fallback
    private String systemLookup(String domain) {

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


    // Print server arrays
    private void printServers(String label, String[] servers) {
        System.out.println(label + ": " + Arrays.toString(servers));
    }
}