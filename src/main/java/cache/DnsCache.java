package cache;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.Expiry;
import org.xbill.DNS.Name;

import java.time.Duration;

public class DnsCache {

    // Each address lives only as long as its own TTL
    private final Cache<String, Answer> addressCache =
            Caffeine.newBuilder()
                    .maximumSize(2048)
                    .expireAfter(Expiry.writing(
                            (String key, Answer answer) ->
                                    Duration.ofSeconds(answer.ttl())))
                    .build();

    private final Cache<Name, String[]> tldCache =
            Caffeine.newBuilder()
                    .maximumSize(1500)
                    .expireAfterWrite(Duration.ofSeconds(360))
                    .build();

    public Answer getAddress(String domain) {
        return addressCache.getIfPresent(domain);
    }

    public void putAddress(String domain, Answer answer) {
        addressCache.put(domain, answer);
    }

    public String[] getTldServers(Name zone) {
        return tldCache.getIfPresent(zone);
    }

    public void putTldServers(Name zone, String[] servers) {
        tldCache.put(zone, servers);
    }
}