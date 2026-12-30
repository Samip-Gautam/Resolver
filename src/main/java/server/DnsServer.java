
package server;

import resolver.DnsResolver;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.nio.charset.StandardCharsets;

public class DnsServer {

    private static final int PORT = 5300;
    private static final int BUFFER_SIZE = 1024;

    private static final resolver.DnsResolver.DnsResolver resolver = new DnsResolver.DnsResolver();

    public static void main(String[] args) {

        try (DatagramSocket socket = new DatagramSocket(PORT)) {

            System.out.println("DNS Server listening on port " + PORT);

            while (true) {

                byte[] buffer = new byte[BUFFER_SIZE];

                DatagramPacket request =
                        new DatagramPacket(buffer, buffer.length);

                socket.receive(request);

                String domain = new String(
                        request.getData(),
                        request.getOffset(),
                        request.getLength(),
                        StandardCharsets.UTF_8
                ).trim();

                System.out.println("Client requested: " + domain);

                // Resolve domain
                String ip = resolver.resolve(domain);

                // Prepare client response
                String response = (ip != null)
                        ? ip
                        : "Resolution failed";

                byte[] responseData =
                        response.getBytes(StandardCharsets.UTF_8);

                DatagramPacket reply = new DatagramPacket(
                        responseData,
                        responseData.length,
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
}
