package cn.simpmc.ipcheck;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

import cn.simpmc.ipcheck.util.DisplayNames;

class DisplayNamesTest {
    @Test
    void usesBrandSpellingForKnownProviders() {
        assertEquals("IPHub", DisplayNames.of("iphub"));
        assertEquals("ProxyRadar", DisplayNames.of("proxyradar"));
        assertEquals("IPinfo", DisplayNames.of("ipinfo"));
        assertEquals("Cloudflare ASN", DisplayNames.of("cloudflare-asn"));
        assertEquals("Hetzner", DisplayNames.of("hetzner"));
        assertEquals("TOR", DisplayNames.of("tor"));
        assertEquals("AWS", DisplayNames.of("aws"));
        assertEquals("Alibaba CDN", DisplayNames.of("alibaba-cdn"));
        assertEquals("Tencent Cloud", DisplayNames.of("tencent"));
    }

    @Test
    void capitalisesUnknownIdentifiers() {
        assertEquals("Myprovider", DisplayNames.of("myprovider"));
        // An identifier that is already all-caps is left alone.
        assertEquals("ACME", DisplayNames.of("ACME"));
    }

    @Test
    void handlesBlankInput() {
        assertEquals("-", DisplayNames.of(null));
        assertEquals("-", DisplayNames.of("  "));
    }
}
