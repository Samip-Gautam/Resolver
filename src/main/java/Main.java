import org.xbill.DNS.Section;

import java.io.IOException;

class Main {
    public static void main(String[] args) throws IOException {
        System.out.println(Resolver.resolve("google.com."));
    }
}