import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import org.xbill.DNS.*;
import org.xbill.DNS.Record;

import java.io.IOException;
import java.time.Duration;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;

public class Resolver {
    static final List<String> ROOTS = List.of(
            "198.41.0.4", "170.247.170.2", "192.33.4.12", "199.7.91.13",
            "192.203.230.10", "192.5.5.241", "192.112.36.4", "198.97.190.53",
            "192.36.148.17", "192.58.128.30", "193.0.14.129", "199.7.83.42",
            "202.12.27.33");

    static final Cache<String, String> cache = Caffeine.newBuilder()
            .maximumSize(2048)
            .expireAfterWrite(Duration.ofSeconds(300))
            .build();

    static String resolve(String qname) throws IOException {
        return resolve(qname, 0);
    }

    static String resolve(String qname, int hop) throws IOException {
        var name = Name.fromString(qname, Name.root);
        var key = name.toString().toLowerCase(Locale.ROOT);

        var cached = cache.getIfPresent(key);
        if (cached != null) {
            System.out.println("Cache hit: " + key);
            return cached;
        }
        System.out.println("Cache miss: " + key);

        var query = Message.newQuery(Record.newRecord(name, Type.A, DClass.IN));
        query.getHeader().unsetFlag(Flags.RD);

        var ip = walk(ROOTS, query, hop);
        cache.put(key, ip);
        return ip;
    }

    // Try servers one by one; a dead end falls back to the next one
    static String walk(List<String> servers, Message query, int hop) throws IOException {
        if (hop >= 50) throw new IOException("Too many hops");
        System.out.println("Hop " + hop + ": " + servers);
        var tried = new HashSet<List<Record>>();

        for (var server : servers) {
            try {
                var resolver = new SimpleResolver(server);
                resolver.setTimeout(Duration.ofSeconds(2));
                var reply = resolver.send(query);

                int code = reply.getRcode();
                if (code != Rcode.NOERROR && code != Rcode.NXDOMAIN) continue;

                var answer = reply.getSection(Section.ANSWER);
                for (var r : answer)
                    if (r instanceof ARecord a) return a.getAddress().getHostAddress();
                for (var r : answer)
                    if (r instanceof CNAMERecord c) return resolve(c.getTarget().toString(), hop + 1);

                var authority = reply.getSection(Section.AUTHORITY);
                if (!tried.add(authority)) continue; // same dead end

                var ips = nextServers(reply);
                if (!ips.isEmpty()) return walk(ips, query, hop + 1);

                for (var r : authority) { // no glue, look up NS names
                    if (!(r instanceof NSRecord ns)) continue;
                    try {
                        var ip = resolve(ns.getTarget().toString(), hop + 1);
                        return walk(List.of(ip), query, hop + 1);
                    } catch (IOException e) {
                        System.out.println("Dead end via " + ns.getTarget());
                    }
                }
            } catch (IOException e) {
                System.out.println(server + " failed: " + e.getMessage());
            }
        }
        throw new IOException("No path worked at hop " + hop);
    }

    static List<String> nextServers(Message reply) {
        return reply.getSection(Section.ADDITIONAL).stream()
                .filter(r -> r instanceof ARecord)
                .map(r -> ((ARecord) r).getAddress().getHostAddress())
                .toList();
    }
}