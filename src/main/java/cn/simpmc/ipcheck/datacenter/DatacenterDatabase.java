package cn.simpmc.ipcheck.datacenter;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import cn.simpmc.ipcheck.util.Cidr;
import cn.simpmc.ipcheck.util.IpUtil;

/**
 * Offline lookup over cloud provider and proxy CIDR lists. Every provider keeps
 * its own merged, disjoint interval table so a match can be attributed back to
 * the provider that published the range.
 */
public final class DatacenterDatabase {
    private final Map<String, Table> tables;

    private DatacenterDatabase(Map<String, Table> tables) {
        this.tables = Map.copyOf(tables);
    }

    public static Builder builder() {
        return new Builder();
    }

    public Set<String> providers() {
        return tables.keySet();
    }

    /** Returns the first blocked provider whose ranges contain the address. */
    public Optional<String> blockedProvider(InetAddress address, Collection<String> blockedProviders) {
        byte[] bytes = IpUtil.canonicalBytes(address);
        for (String provider : blockedProviders) {
            Table table = tables.get(provider);
            if (table != null && table.contains(bytes)) {
                return Optional.of(provider);
            }
        }
        return Optional.empty();
    }

    /** Returns any provider whose ranges contain the address. */
    public Optional<String> providerOf(InetAddress address) {
        byte[] bytes = IpUtil.canonicalBytes(address);
        for (Map.Entry<String, Table> entry : tables.entrySet()) {
            if (entry.getValue().contains(bytes)) {
                return Optional.of(entry.getKey());
            }
        }
        return Optional.empty();
    }

    public int rangeCount() {
        int total = 0;
        for (Table table : tables.values()) {
            total += table.size();
        }
        return total;
    }

    private static final class Table {
        private final long[] starts4;
        private final long[] ends4;
        private final byte[][] starts6;
        private final byte[][] ends6;

        private Table(long[] starts4, long[] ends4, byte[][] starts6, byte[][] ends6) {
            this.starts4 = starts4;
            this.ends4 = ends4;
            this.starts6 = starts6;
            this.ends6 = ends6;
        }

        private int size() {
            return (starts4.length + starts6.length);
        }

        private boolean contains(byte[] address) {
            return address.length == 4 ? contains4(toLong4(address)) : contains6(address);
        }

        private boolean contains4(long address) {
            int low = 0;
            int high = starts4.length - 1;
            while (low <= high) {
                int middle = (low + high) >>> 1;
                if (starts4[middle] <= address) {
                    if (ends4[middle] >= address) {
                        return true;
                    }
                    low = middle + 1;
                } else {
                    high = middle - 1;
                }
            }
            return false;
        }

        private boolean contains6(byte[] address) {
            int low = 0;
            int high = starts6.length - 1;
            while (low <= high) {
                int middle = (low + high) >>> 1;
                if (compare(starts6[middle], address) <= 0) {
                    if (compare(ends6[middle], address) >= 0) {
                        return true;
                    }
                    low = middle + 1;
                } else {
                    high = middle - 1;
                }
            }
            return false;
        }
    }

    public static final class Builder {
        private final Map<String, List<long[]>> ipv4 = new LinkedHashMap<>();
        private final Map<String, List<byte[][]>> ipv6 = new LinkedHashMap<>();

        private Builder() {
        }

        public Builder addAll(String provider, Iterable<String> lines) {
            for (String line : lines) {
                if (line != null) {
                    add(provider, line);
                }
            }
            return this;
        }

        public Builder add(String provider, String line) {
            String value = line.trim();
            if (value.isEmpty() || value.startsWith("#") || value.startsWith("//")) {
                return this;
            }
            Cidr cidr;
            try {
                cidr = Cidr.parse(value);
            } catch (IllegalArgumentException exception) {
                return this;
            }
            byte[] network = cidr.networkBytes();
            int prefix = cidr.prefix();
            if (network.length == 4) {
                long start = toLong4(network);
                int hostBits = 32 - prefix;
                long end = hostBits >= 32 ? 0xFFFFFFFFL : start | ((1L << hostBits) - 1L);
                ipv4.computeIfAbsent(provider, key -> new ArrayList<>()).add(new long[] {start, end});
            } else {
                byte[] end = network.clone();
                for (int bit = prefix; bit < 128; bit++) {
                    end[bit / 8] |= (byte) (0x80 >>> (bit % 8));
                }
                ipv6.computeIfAbsent(provider, key -> new ArrayList<>()).add(new byte[][] {network, end});
            }
            return this;
        }

        public DatacenterDatabase build() {
            Map<String, Table> tables = new LinkedHashMap<>();
            for (String provider : union(ipv4.keySet(), ipv6.keySet())) {
                long[][] merged4 = merge4(ipv4.getOrDefault(provider, List.of()));
                List<byte[][]> merged6 = merge6(ipv6.getOrDefault(provider, List.of()));
                tables.put(provider, new Table(merged4[0], merged4[1],
                        merged6.stream().map(pair -> pair[0]).toArray(byte[][]::new),
                        merged6.stream().map(pair -> pair[1]).toArray(byte[][]::new)));
            }
            return new DatacenterDatabase(tables);
        }

        private static Set<String> union(Set<String> first, Set<String> second) {
            java.util.LinkedHashSet<String> all = new java.util.LinkedHashSet<>(first);
            all.addAll(second);
            return all;
        }

        private static long[][] merge4(List<long[]> ranges) {
            List<long[]> merged = new ArrayList<>(ranges);
            merged.sort(Comparator.comparingLong(range -> range[0]));
            List<long[]> result = new ArrayList<>();
            for (long[] range : merged) {
                long[] last = result.isEmpty() ? null : result.get(result.size() - 1);
                if (last != null && range[0] <= last[1] + 1L) {
                    last[1] = Math.max(last[1], range[1]);
                } else {
                    result.add(new long[] {range[0], range[1]});
                }
            }
            long[] starts = new long[result.size()];
            long[] ends = new long[result.size()];
            for (int index = 0; index < result.size(); index++) {
                starts[index] = result.get(index)[0];
                ends[index] = result.get(index)[1];
            }
            return new long[][] {starts, ends};
        }

        private static List<byte[][]> merge6(List<byte[][]> ranges) {
            List<byte[][]> merged = new ArrayList<>(ranges);
            merged.sort((left, right) -> compare(left[0], right[0]));
            List<byte[][]> result = new ArrayList<>();
            for (byte[][] range : merged) {
                byte[][] last = result.isEmpty() ? null : result.get(result.size() - 1);
                if (last != null && compare(range[0], last[1]) <= 0) {
                    if (compare(range[1], last[1]) > 0) {
                        last[1] = range[1];
                    }
                } else {
                    result.add(new byte[][] {range[0], range[1]});
                }
            }
            return result;
        }
    }

    private static long toLong4(byte[] bytes) {
        return ((long) (bytes[0] & 0xff) << 24)
                | ((long) (bytes[1] & 0xff) << 16)
                | ((long) (bytes[2] & 0xff) << 8)
                | (bytes[3] & 0xffL);
    }

    private static int compare(byte[] left, byte[] right) {
        for (int index = 0; index < left.length; index++) {
            int difference = (left[index] & 0xff) - (right[index] & 0xff);
            if (difference != 0) {
                return difference;
            }
        }
        return 0;
    }
}
