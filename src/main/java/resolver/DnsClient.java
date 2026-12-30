
package resolver;

import org.xbill.DNS.*;
import org.xbill.DNS.Record;

import java.time.Duration;
import java.util.Set;

public class DnsClient {

    private static final Duration QUERY_TIMEOUT =
            Duration.ofSeconds(2);

    public Message buildQuery(Name name) throws Exception {

        Record record = Record.newRecord(
                name,
                Type.A,
                DClass.IN
        );

        Message query = Message.newQuery(record);

        query.getHeader().unsetFlag(Flags.RD);

        return query;
    }

    public Message queryFirstAvailable(
            String[] servers,
            Message query,
            Set<String> failedServerIps
    ) {

        for (String server : servers) {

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
}
