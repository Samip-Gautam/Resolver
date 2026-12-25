import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;

class Server {
    public static void main(String[] args) throws IOException, InterruptedException {
        try (var socket = new DatagramSocket(
                new InetSocketAddress(5300)
        )) {
            System.out.println("DNS Server is listening on: " + socket.getLocalAddress());

            do {
                byte[] buffer = new byte[512];
                var packet = new DatagramPacket(buffer, buffer.length);
                socket.receive(packet);
                String qname = new String(packet.getData(), 0, packet.getLength()).trim();
                try {
                    String ip = Resolver.resolve(qname);
                    System.out.println("Resolved IP: " + ip);

                    byte[] response = ip.getBytes();

                    var responsePacket = new DatagramPacket(
                            response,
                            response.length,
                            packet.getAddress(),
                            packet.getPort()
                    );
                    socket.send(responsePacket);
                } catch (Exception e) {
                    System.out.println("Failed " + qname + ": " + e.getMessage());
                    socket.close();
                }
            }while (true);
        }
    }
}