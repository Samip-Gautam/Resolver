package server;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.SocketException;
import java.util.concurrent.Executors;

class Server {
    public static void main(String[] args) throws IOException {
        try (var socket = new DatagramSocket(new InetSocketAddress(5300));
             var executor = Executors.newVirtualThreadPerTaskExecutor()) {

            System.out.println("DNS Server.Server is listening on: " + socket.getLocalAddress());

            while (!socket.isClosed()) {
                byte[] buffer = new byte[512];
                var packet = new DatagramPacket(buffer, buffer.length);
                try {
                    socket.receive(packet);
                } catch (SocketException e) {
                    if (socket.isClosed()) break; // closed on purpose after an answer
                    throw e;
                }
                executor.submit(() -> handle(socket, packet));
            }
        }
    }

    static void handle(DatagramSocket socket, DatagramPacket packet) {
        String qname = new String(packet.getData(), 0, packet.getLength()).trim();
        try {
            String ip = Resolver.resolve(qname);
            System.out.println("Resolved IP: " + ip);

            byte[] response = ip.getBytes();
            socket.send(new DatagramPacket(response, response.length, packet.getSocketAddress()));
        } catch (Exception e) {
            System.out.println("Failed " + qname + ": " + e.getMessage());
        }
    }
}