import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import org.xbill.DNS.*;
import org.xbill.DNS.Record;
import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class Resolver {
    static final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();
    static final Cache<String, String> cache = Caffeine.newBuilder()
            .maximumSize(2048)
            .expireAfterWrite(Duration.ofSeconds(300))
            .build();

    static String resolve(String qname) throws IOException, ExecutionException, InterruptedException {
        var key = Name.fromString(qname, Name.root).toString().toLowerCase(Locale.ROOT);

        var ip = cache.getIfPresent(key);
        if (ip != null) {
            System.out.println("Cache hit: " + key);
            return ip;
        }

        System.out.println("Cache miss: " + key);
        ip = lookUp(key);
        cache.put(key, ip);
        return ip;
    }

    static String lookUp(String qname) throws IOException, ExecutionException, InterruptedException {
        var question = Record.newRecord(Name.fromString(qname), Type.A, DClass.IN);
        var query = Message.newQuery(question);
        query.getHeader().unsetFlag(Flags.RD);

        var servers = List.of("198.41.0.4");

        for (int hop = 0; hop < 10; hop++) {
            System.out.println("Servers: " + servers + " Domain: " + qname);

            var tasks = servers.stream()
                    .map(server -> (Callable<Message>) () -> {
                        var resolver = new SimpleResolver(server);
                        resolver.setTimeout(Duration.ofSeconds(3));
                        var res = resolver.send(query.clone());
                        int code = res.getRcode();
                        if (code != Rcode.NOERROR && code != Rcode.NXDOMAIN)
                            throw new IOException(server + " said " + Rcode.string(code));
                        executor.shutdown();
                        return res;
                    })
                    .toList();

            Message reply;
            reply = executor.invokeAny(tasks);
            for (var r : reply.getSection(Section.ANSWER)) {
                if (r instanceof ARecord a) return a.getAddress().getHostAddress();
            }

            var ips = nextServers(reply);
            if (!ips.isEmpty()) { servers = ips; continue; }

            var ns = reply.getSection(Section.AUTHORITY).stream()
                    .filter(r -> r instanceof NSRecord).findFirst();
            if (ns.isEmpty()) break;
            servers = List.of(resolve(((NSRecord) ns.get()).getTarget().toString()));
        }
        System.out.println("Can't resolve " + qname);
        executor.shutdown();
        return "";
    }

    static List<String> nextServers(Message reply) {
        return reply.getSection(Section.ADDITIONAL).stream()
                .filter(r -> r instanceof ARecord)
                .map(r -> ((ARecord) r).getAddress().getHostAddress())
                .toList();
    }
}