import { describe, expect, it } from "vitest";
import { totpUri } from "../src/lib/mfa";

describe("authenticator setup URI", () => {
  it("preserves the issuer and encodes an email with a tag", () => {
    expect(totpUri("editor+tag@example.test", "BASE32SECRET"))
      .toBe("otpauth://totp/Kyorux%20KyUI:editor%2Btag%40example.test?secret=BASE32SECRET&issuer=Kyorux%20KyUI");
  });
});
