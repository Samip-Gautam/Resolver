import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import org.xbill.DNS.*;
import org.xbill.DNS.Record;

import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class Resolver {
    static final Cache<String, String> cache = Caffeine.newBuilder()
            .maximumSize(2048)
            .expireAfterWrite(Duration.ofSeconds(300))
            .build();

    static String resolve(String qname) throws IOException {
        var key = Name.fromString(qname, Name.root).toString().toLowerCase(Locale.ROOT); //For example, Google.com becomes google.com.

        var ip = cache.getIfPresent(key);
        if (ip != null) {
            System.out.println("Cache hit: " + key);
            return ip;
        }

        System.out.println("Cache miss");
        ip = lookUp(key);
        cache.put(key, ip);
        return ip;
    }

    static String lookUp(String qname) throws IOException {
        var question = Record.newRecord(Name.fromString(qname), Type.A, DClass.IN);
        var query = Message.newQuery(question);
        String server = "198.41.0.4";

        for (int hop = 0; hop < 10; hop++) {
            var resolver = new SimpleResolver(server);
            resolver.setTimeout(Duration.ofSeconds(3));
            System.out.println("Server: " + server + " Domain: " + query);
            var reply = resolver.send(query);

            for (var r : reply.getSection(Section.ANSWER)) {
                if (r instanceof ARecord a) return a.getAddress().getHostAddress();
            }

            var ips = nextServers(reply);
            if (!ips.isEmpty()) { server = ips.getFirst(); continue; }

            var ns = reply.getSection(Section.AUTHORITY).stream()
                    .filter(r -> r instanceof NSRecord).findFirst();
            if (ns.isEmpty()) break;
            server = resolve(((NSRecord) ns.get()).getTarget().toString());
        }
        throw new IOException("Can't resolve " + qname);
    }

    static List<String> nextServers(Message reply) {
        return reply.getSection(Section.ADDITIONAL).stream()
                .filter(r -> r instanceof ARecord)
                .map(r -> ((ARecord) r).getAddress().getHostAddress())
                .toList();
    }
}