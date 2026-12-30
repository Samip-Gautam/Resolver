package server;

import resolver.DnsResolver;
import org.xbill.DNS.*;
import org.xbill.DNS.Record;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.util.Arrays;

public class DnsServer {

    private static final int PORT = 5300;
    private static final int BUFFER_SIZE = 512; // standard DNS-over-UDP limit
    private static final long DEFAULT_TTL = 60;  // resolver doesn't expose the real TTL yet

    private static final DnsResolver resolver = new DnsResolver();

    public static void main(String[] args) {

        try (DatagramSocket socket = new DatagramSocket(PORT)) {

            System.out.println("DNS Server listening on port " + PORT);

            while (true) {

                byte[] buffer = new byte[BUFFER_SIZE];

                DatagramPacket request =
                        new DatagramPacket(buffer, buffer.length);

                socket.receive(request);

                // Trim to just the bytes this packet actually contains
                byte[] queryBytes = Arrays.copyOfRange(
                        request.getData(),
                        request.getOffset(),
                        request.getOffset() + request.getLength()
                );

                byte[] responseBytes;

                try {
                    Message query = new Message(queryBytes);
                    responseBytes = handleQuery(query);

                } catch (Exception e) {
                    // Not a well-formed DNS message: drop it, don't crash
                    System.out.println("Bad DNS query: " + e.getMessage());
                    continue;
                }

                DatagramPacket reply = new DatagramPacket(
                        responseBytes,
                        responseBytes.length,
                        request.getAddress(),
                        request.getPort()
                );

                socket.send(reply);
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

        System.out.println("Client requested: " + domain);

        Message response = new Message(query.getHeader().getID());
        response.getHeader().setFlag(Flags.QR); // mark this as a response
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