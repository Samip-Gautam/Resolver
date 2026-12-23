import org.xbill.DNS.*;
import org.xbill.DNS.Record;

import java.io.IOException;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.List;

import static org.xbill.DNS.Record.newRecord;

public class Resolver {

    static String resolve(String qname) throws IOException {
        var question = Record.newRecord(Name.fromString(qname, Name.root), Type.A, DClass.IN);
        var query = Message.newQuery(question);

        String server = "198.41.0.4";

        for (int hop = 0; hop<10; hop++) {
            var resolver = new SimpleResolver(server);
            resolver.setTimeout(Duration.ofSeconds(3));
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
        return reply.getSection(Section.ADDITIONAL)
                .stream()
                .filter(r -> r instanceof ARecord)
                .map(r -> ((ARecord) r)
                        .getAddress()
                        .getHostAddress())
                .toList();
    }
}