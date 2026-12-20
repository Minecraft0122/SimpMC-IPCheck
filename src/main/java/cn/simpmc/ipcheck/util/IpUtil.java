package cn.simpmc.ipcheck.util;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.regex.Pattern;

/** IP text handling that never performs a DNS lookup. */
public final class IpUtil {
    private static final Pattern ADDRESS_CHARS = Pattern.compile("[0-9a-fA-F:.]+");

    private IpUtil() {
    }

    public static InetAddress parse(String value) {
        if (value == null) {
            throw new IllegalArgumentException("empty address");
        }
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("empty address");
        }
        if (!ADDRESS_CHARS.matcher(trimmed).matches()) {
            throw new IllegalArgumentException("not an IP address: " + value);
        }
        try {
            return InetAddress.getByName(trimmed);
        } catch (UnknownHostException exception) {
            throw new IllegalArgumentException("not an IP address: " + value, exception);
        }
    }

    /** Returns 4 bytes for IPv4 (including IPv4-mapped IPv6) and 16 bytes for IPv6. */
    public static byte[] canonicalBytes(InetAddress address) {
        byte[] raw = address.getAddress();
        if (raw.length == 16 && isIpv4Mapped(raw)) {
            return new byte[] {raw[12], raw[13], raw[14], raw[15]};
        }
        return raw;
    }

    private static boolean isIpv4Mapped(byte[] raw) {
        for (int index = 0; index < 10; index++) {
            if (raw[index] != 0) {
                return false;
            }
        }
        return (raw[10] & 0xff) == 0xff && (raw[11] & 0xff) == 0xff;
    }

    public static String normalize(InetAddress address) {
        return normalizeBytes(canonicalBytes(address));
    }

    public static String normalize(String value) {
        return normalize(parse(value));
    }

    public static String normalizeBytes(byte[] bytes) {
        if (bytes.length == 4) {
            return (bytes[0] & 0xff) + "." + (bytes[1] & 0xff) + "." + (bytes[2] & 0xff) + "." + (bytes[3] & 0xff);
        }
        try {
            return InetAddress.getByAddress(bytes).getHostAddress();
        } catch (UnknownHostException exception) {
            throw new IllegalArgumentException("invalid address bytes", exception);
        }
    }

    public static boolean isPrivate(InetAddress address) {
        byte[] bytes = canonicalBytes(address);
        if (address.isAnyLocalAddress() || address.isLoopbackAddress() || address.isLinkLocalAddress()
                || address.isSiteLocalAddress()) {
            return true;
        }
        if (bytes.length == 4) {
            int first = bytes[0] & 0xff;
            int second = bytes[1] & 0xff;
            return first == 10
                    || (first == 172 && second >= 16 && second <= 31)
                    || (first == 192 && second == 168)
                    || (first == 100 && second >= 64 && second <= 127);
        }
        return (bytes[0] & 0xfe) == 0xfc;
    }

    /**
     * Builds a SQL LIKE prefix such as {@code "1.2.3."} for an IPv4 subnet whose
     * prefix length is a whole number of octets. Returns {@code null} when the
     * address is IPv6 or the prefix does not fall on an octet boundary.
     */
    public static String subnetPattern(String ip, int prefix) {
        byte[] bytes = canonicalBytes(parse(ip));
        if (bytes.length != 4 || prefix < 8 || prefix > 32 || prefix % 8 != 0) {
            return null;
        }
        StringBuilder builder = new StringBuilder();
        for (int index = 0; index < prefix / 8; index++) {
            builder.append(bytes[index] & 0xff).append('.');
        }
        return builder.toString();
    }
}
