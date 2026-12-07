package top.egon.cola.platform.tianquan.shoubing.starter.ingress;

import java.net.InetAddress;
import java.util.List;

final class TenantIngressPeerPolicy {
    private final List<CidrVO> ranges;

    TenantIngressPeerPolicy(List<String> entries) {
        ranges = entries.stream().map(CidrVO::from).toList();
    }

    boolean allows(String peer) {
        try {
            byte[] address = InetAddress.ofLiteral(peer).getAddress();
            return ranges.stream().anyMatch(cidr -> cidr.matches(address));
        } catch (IllegalArgumentException | NullPointerException invalid) {
            return false;
        }
    }

    private record CidrVO(byte[] network, int prefix) {
        private static CidrVO from(String raw) {
            String[] parts = raw.split("/", -1);
            byte[] network = InetAddress.ofLiteral(parts[0]).getAddress();
            int bits = network.length * Byte.SIZE;
            int prefix = parts.length == 1 ? bits : Integer.parseInt(parts[1]);
            if (parts.length > 2 || prefix < 1 || prefix > bits) {
                throw new IllegalArgumentException("Invalid tenant ingress peer range");
            }
            return new CidrVO(network, prefix);
        }

        private boolean matches(byte[] address) {
            if (address.length != network.length) {
                return false;
            }
            for (int index = 0; index * Byte.SIZE < prefix; index++) {
                int bits = Math.min(Byte.SIZE, prefix - index * Byte.SIZE);
                int mask = 0xff << (Byte.SIZE - bits) & 0xff;
                if ((address[index] & mask) != (network[index] & mask)) {
                    return false;
                }
            }
            return true;
        }
    }
}
