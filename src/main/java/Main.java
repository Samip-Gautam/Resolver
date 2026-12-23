import org.xbill.DNS.Section;

import java.io.IOException;
import java.util.Scanner;

class Main {
    public static void main(String[] args) throws IOException {
        Scanner sc = new Scanner(System.in);
        String qname = new String();
        System.out.println("Domain Name: ");
        qname = sc.nextLine();
        if (!qname.endsWith(".")) {
            qname = qname + ".";
        }

        System.out.println(Resolver.resolve(qname));
    }
}