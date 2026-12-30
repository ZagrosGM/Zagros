export type CertificateMode = "ref" | "paste" | "path" | "auto";

/**
 * Resolve the certificate mode against the cell that is actually displayed.
 *
 * WEB direct HTTPS deliberately does not offer runtime self-signed certificates.
 * The wizard can reach that cell through its default security selection without
 * calling pickSecurity, so an initial `auto` value must not survive as an
 * invisible state: a controlled select would visually fall back to the first
 * option ("stored certificate") while the conditional picker stayed hidden.
 */
export function resolveCertificateMode(
  protocolId: string | null | undefined,
  securityId: string | null | undefined,
  requested: CertificateMode,
): CertificateMode {
  if (protocolId === "webproxy" && securityId === "tls" && requested === "auto") {
    return "ref";
  }
  return requested;
}
