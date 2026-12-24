import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Scanner;

import static java.lang.Thread.sleep;

class Server {
    public static void main(String[] args) throws IOException, InterruptedException {
        var socket = new DatagramSocket(
                new InetSocketAddress("127.0.0.1", 5300)
        );

        System.out.println("DNS Server is listening on: " + socket.getLocalAddress());

        do {
            byte[] buffer = new byte[512];
            var packet = new DatagramPacket(buffer, buffer.length);
            socket.receive(packet);
            String qname = new String(packet.getData(), 0, packet.getLength()).trim();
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
        }while (true);
    }
}