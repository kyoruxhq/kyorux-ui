import dns from "node:dns/promises";
import { BlockList, isIP, type LookupFunction } from "node:net";
import { z } from "zod";

export const GatewayUrl = z.string().trim().refine((value) => {
  const url = URL.parse(value);
  return url && /^https?:\/\/[^/]+/i.test(value) && !/[?#\\\x00-\x1f]/.test(value)
    && !url.username && !url.password && !/^https?:\/\/[^/]*@/i.test(value) && url.port !== "0";
}, "Expected an HTTP(S) URL without credentials, query or fragment");

const restricted = new BlockList();
restricted.addSubnet("169.254.0.0", 16);
restricted.addSubnet("fe80::", 10, "ipv6");
restricted.addSubnet("fd00:ec2::", 32, "ipv6");
restricted.addSubnet("64:ff9b::", 96, "ipv6");
restricted.addSubnet("64:ff9b:1::", 48, "ipv6");
restricted.addAddress("100.100.100.200");
restricted.addAddress("168.63.129.16");
// IPv4-compatible, IPv4-translated and 6to4 representations of the same networks.
for (const prefix of ["::", "::ffff:0:", "::ffff:"]) {
  restricted.addSubnet(prefix + "a9fe:0", 112, "ipv6");
  restricted.addAddress(prefix + "6464:64c8", "ipv6");
  restricted.addAddress(prefix + "a83f:8110", "ipv6");
}
restricted.addSubnet("2002:a9fe::", 32, "ipv6");
restricted.addSubnet("2002:6464:64c8::", 48, "ipv6");
restricted.addSubnet("2002:a83f:8110::", 48, "ipv6");

export class GatewayUrlError extends Error {
  readonly statusCode = 400;
  constructor() { super("Invalid or disallowed gateway URL"); }
}

const host = (url: URL) => url.hostname.replace(/^\[|\]$/g, "");
const entries = (list: string) => list ? list.split(",").map((s) => s.trim()) : [];

export class GatewayPolicy {
  private origins = new Set<string>();
  private networks = new BlockList();
  private exceptions = new BlockList();

  get hasAllowlist() { return this.origins.size > 0 || this.networks.rules.length > 0; }

  constructor(origins = "", cidrs = "") {
    for (const value of entries(origins)) {
      if (!GatewayUrl.safeParse(value).success || new URL(value).pathname !== "/") {
        throw new Error("Invalid KYUI_ALLOWED_GATEWAY_ORIGINS");
      }
      this.origins.add(new URL(value).origin);
    }
    for (const value of entries(cidrs)) {
      const [address, bits] = value.split("/");
      const family = isIP(address ?? "");
      const prefix = Number(bits);
      if (!address || !family || !/^[^/%]+\/\d+$/.test(value) || prefix > (family === 4 ? 32 : 128)) {
        throw new Error("Invalid KYUI_ALLOWED_GATEWAY_CIDRS");
      }
      const type = family === 4 ? "ipv4" : "ipv6";
      this.networks.addSubnet(address, prefix, type);
      // A broad network grant must not implicitly include infrastructure endpoints.
      if (restricted.check(address, type) && (prefix === (family === 4 ? 32 : 128)
          || (address.startsWith("169.254.") && prefix >= 16)
          || (/^fe[89ab]/i.test(address) && prefix >= 10))) {
        this.exceptions.addSubnet(address, prefix, type);
      }
    }
  }

  private check(url: URL, address: string) {
    const type = isIP(address) === 4 ? "ipv4" : "ipv6";
    const origin = this.origins.has(url.origin);
    if (restricted.check(address, type)) {
      if (!(origin && isIP(host(url))) && !this.exceptions.check(address, type)) throw new GatewayUrlError();
    } else if (!origin && this.hasAllowlist && !this.networks.check(address, type)) {
      throw new GatewayUrlError();
    }
  }

  parse(value: string) {
    const parsed = GatewayUrl.safeParse(value);
    if (!parsed.success) throw new GatewayUrlError();
    const url = new URL(parsed.data);
    if (isIP(host(url))) this.check(url, host(url));
    else if (this.origins.size && !this.origins.has(url.origin) && !this.networks.rules.length) throw new GatewayUrlError();
    return url;
  }

  private async resolve(url: URL) {
    const addresses = await dns.lookup(host(url), { all: true });
    if (!addresses.length) throw new GatewayUrlError();
    for (const { address } of addresses) this.check(url, address);
    return addresses;
  }

  async validate(value: string) {
    const url = this.parse(value);
    if (!isIP(host(url))) await this.resolve(url).catch(() => { throw new GatewayUrlError(); });
    return url.href.replace(/\/+$/, "");
  }

  // Return the checked answers directly to the socket on every new connection.
  lookup(url: URL): LookupFunction {
    return (_hostname, options, callback) => {
      void this.resolve(url).then((answers) => {
        if (options.all) callback(null, answers);
        else callback(null, answers[0]!.address, answers[0]!.family);
      }, (error) => callback(error, ""));
    };
  }
}
