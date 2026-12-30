
package resolver;

import org.xbill.DNS.*;
import org.xbill.DNS.Record;

import java.time.Duration;
import java.util.Set;
import java.util.concurrent.*;

public class DnsClient {

    private static final Duration QUERY_TIMEOUT =
            Duration.ofSeconds(2);

    private final ExecutorService executor =
            Executors.newVirtualThreadPerTaskExecutor();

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

    // Query all servers concurrently; consume the first valid response
    public Message queryFirstAvailable(
            String[] servers,
            Message query,
            Set<String> failedServerIps
    ) {

        ExecutorCompletionService<Message> completion =
                new ExecutorCompletionService<>(executor);

        int submitted = 0;

        for (String server : servers) {

            if (failedServerIps.contains(server)) {
                continue;
            }

            completion.submit(() -> {

                try {
                    SimpleResolver resolver = new SimpleResolver(server);
                    resolver.setTimeout(QUERY_TIMEOUT);

                    Message reply = resolver.send(query);

                    if (reply.getHeader().getID() != query.getHeader().getID()) {
                        failedServerIps.add(server);
                        return null;
                    }

                    int rcode = reply.getRcode();

                    if (rcode == Rcode.NOERROR || rcode == Rcode.NXDOMAIN) {
                        return reply;
                    }

                    return null;

                } catch (Exception e) {
                    failedServerIps.add(server);
                    return null;
                }
            });

            submitted++;
        }

        try {
            for (int i = 0; i < submitted; i++) {

                Future<Message> future =
                        completion.poll(3, TimeUnit.SECONDS);

                if (future == null) {
                    break;
                }

                Message reply = future.get();

                if (reply != null) {
                    return reply;
                }
            }

        } catch (Exception e) {
            Thread.currentThread().interrupt();
        }

        return null;
    }
}
