package server;

import resolver.DnsResolver;
import org.xbill.DNS.*;
import org.xbill.DNS.Record;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class DnsServer {

    private static final int PORT = 5300;
    private static final int BUFFER_SIZE = 512;
    private static final long DEFAULT_TTL = 60;

    private static final DnsResolver resolver = new DnsResolver();

    public static void main(String[] args) {

        try (DatagramSocket socket = new DatagramSocket(PORT);
             ExecutorService executor =
                     Executors.newVirtualThreadPerTaskExecutor()) {

            System.out.println("DNS Server listening on port " + PORT);

            // This loop does ONLY receiving. It never resolves anything itself,
            // so it can always get back to socket.receive() for the next packet.
            while (true) {

                byte[] buffer = new byte[BUFFER_SIZE];

                DatagramPacket request =
                        new DatagramPacket(buffer, buffer.length);

                socket.receive(request);

                // Copy out everything we need BEFORE handing off to another
                // thread, since `request` and `buffer` will be reused/overwritten
                // the moment this loop goes around again.
                byte[] queryBytes = Arrays.copyOfRange(
                        request.getData(),
                        request.getOffset(),
                        request.getOffset() + request.getLength()
                );
                InetAddress clientAddress = request.getAddress();
                int clientPort = request.getPort();

                // Hand this one request off to its own virtual thread.
                // The loop above immediately goes back to receive().
                executor.submit(() -> {
                    try {
                        byte[] responseBytes =
                                handleQuery(new Message(queryBytes));

                        DatagramPacket reply = new DatagramPacket(
                                responseBytes,
                                responseBytes.length,
                                clientAddress,
                                clientPort
                        );

                        socket.send(reply);

                    } catch (Exception e) {
                        System.out.println("Bad DNS query: " + e.getMessage());
                    }
                });
            }

        } catch (Exception e) {
            System.out.println("DNS Server error: " + e.getMessage());
            e.printStackTrace();
        }
    }

    // Builds a proper wire-format DNS response for one query message
    private static byte[] handleQuery(Message query) throws Exception {

        Record question = query.getQuestion();
        String domain = question.getName().toString();

        System.out.println("Client requested: " + domain
                + " on " + Thread.currentThread());

        Message response = new Message(query.getHeader().getID());
        response.getHeader().setFlag(Flags.QR);
        response.addRecord(question, Section.QUESTION);

        String ip = resolver.resolve(domain);

        if (ip != null) {
            ARecord answer = new ARecord(
                    question.getName(),
                    DClass.IN,
                    DEFAULT_TTL,
                    InetAddress.getByName(ip)
            );
            response.addRecord(answer, Section.ANSWER);

        } else {
            response.getHeader().setRcode(Rcode.NXDOMAIN);
        }

        return response.toWire();
    }
}
