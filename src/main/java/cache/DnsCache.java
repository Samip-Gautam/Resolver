package cache;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import org.xbill.DNS.Name;

import java.time.Duration;

public class DnsCache {

    private final Cache<String, String> addressCache =
            Caffeine.newBuilder()
                    .maximumSize(2048)
                    .expireAfterWrite(Duration.ofSeconds(300))
                    .build();

    private final Cache<Name, String[]> tldCache =
            Caffeine.newBuilder()
                    .maximumSize(1500)
                    .expireAfterWrite(Duration.ofSeconds(360))
                    .build();

    public String getAddress(String domain) {
        return addressCache.getIfPresent(domain);
    }

    public void putAddress(String domain, String ip) {
        addressCache.put(domain, ip);
    }

    public String[] getTldServers(Name zone) {
        return tldCache.getIfPresent(zone);
    }

    public void putTldServers(Name zone, String[] servers) {
        tldCache.put(zone, servers);
    }
}