package cn.simpmc.ipcheck.util;

import java.net.InetAddress;
import java.util.Arrays;

/** An immutable IPv4 or IPv6 network such as {@code 10.0.0.0/8}. */
public final class Cidr {
    private final String text;
    private final byte[] network;
    private final int prefix;

    private Cidr(String text, byte[] network, int prefix) {
        this.text = text;
        this.network = network;
        this.prefix = prefix;
    }

    public static Cidr parse(String input) {
        if (input == null) {
            throw new IllegalArgumentException("empty address");
        }
        String value = input.trim();
        if (value.isEmpty()) {
            throw new IllegalArgumentException("empty address");
        }
        String addressPart = value;
        int prefix = -1;
        int slash = value.indexOf('/');
        if (slash >= 0) {
            addressPart = value.substring(0, slash);
            String prefixPart = value.substring(slash + 1);
            try {
                prefix = Integer.parseInt(prefixPart);
            } catch (NumberFormatException exception) {
                throw new IllegalArgumentException("invalid prefix: " + input, exception);
            }
        }
        byte[] bytes = IpUtil.canonicalBytes(IpUtil.parse(addressPart));
        int bits = bytes.length * 8;
        if (prefix < 0) {
            prefix = bits;
        }
        if (prefix < 0 || prefix > bits) {
            throw new IllegalArgumentException("invalid prefix: " + input);
        }
        byte[] masked = Arrays.copyOf(bytes, bytes.length);
        clearHostBits(masked, prefix);
        return new Cidr(IpUtil.normalizeBytes(masked) + "/" + prefix, masked, prefix);
    }

    private static void clearHostBits(byte[] bytes, int prefix) {
        for (int bit = prefix; bit < bytes.length * 8; bit++) {
            int index = bit / 8;
            bytes[index] = (byte) (bytes[index] & ~(0x80 >>> (bit % 8)));
        }
    }

    public String text() {
        return text;
    }

    public int prefix() {
        return prefix;
    }

    /** Returns a copy of the masked network bytes (4 for IPv4, 16 for IPv6). */
    public byte[] networkBytes() {
        return network.clone();
    }

    public boolean matches(String address) {
        try {
            return matches(IpUtil.parse(address));
        } catch (IllegalArgumentException exception) {
            return false;
        }
    }

    public boolean matches(InetAddress address) {
        byte[] candidate = IpUtil.canonicalBytes(address);
        if (candidate.length != network.length) {
            return false;
        }
        int wholeBytes = prefix / 8;
        for (int index = 0; index < wholeBytes; index++) {
            if (network[index] != candidate[index]) {
                return false;
            }
        }
        int remainingBits = prefix % 8;
        if (remainingBits == 0) {
            return true;
        }
        int mask = (0xff << (8 - remainingBits)) & 0xff;
        return (network[wholeBytes] & mask) == (candidate[wholeBytes] & mask);
    }

    @Override
    public String toString() {
        return text;
    }
}
