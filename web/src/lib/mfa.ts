export function totpUri(email: string, secret: string): string {
  const issuer = encodeURIComponent("Kyorux KyUI");
  return `otpauth://totp/${issuer}:${encodeURIComponent(email)}?secret=${encodeURIComponent(secret)}&issuer=${issuer}`;
}
