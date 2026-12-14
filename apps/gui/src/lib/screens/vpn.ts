// The VPN and Networks screens' view of the control API's VpnReply (decision 0010 sections 6.3
// and 7): the status vocabulary for each state, and the sentences that say what was left out.
import type { ProfileVpn, SkippedRoute, VpnReply } from "../api/control.generated.ts";
import type { Status } from "../components/status.ts";
import { t, type MessageKey } from "../i18n/index.ts";

/** A profile's VPN settings before the user sets any: off, streams, everything granted. */
export const NO_VPN: ProfileVpn = { on: false, mode: "streams", include: [], exclude: [], offers: [], socks: null };

/** The status mark for the VPN: up, degraded when it falls short of what was asked, and so on. */
export function vpnStatus(vpn: VpnReply): Status {
  switch (vpn.state) {
    case "on":
      return vpn.fallback ? "degraded" : "up";
    case "connecting":
      return "pending";
    case "nothing-to-route":
      return "degraded";
    case "off":
      return "off";
    default:
      return "down";
  }
}

/** The VPN's state in words. A state this build does not know is shown as unknown. */
export function stateWord(vpn: VpnReply): string {
  const key = `vpn.state.${vpn.state}` as MessageKey;
  return t(key in STATE_KEYS ? key : "status.unknown");
}

const STATE_KEYS: Record<string, true> = Object.fromEntries(
  ["off", "connecting", "on", "nothing-to-route", "unavailable", "refused", "failed"].map((s) => [`vpn.state.${s}`, true]),
);

/** Why a network is not routed, as a sentence. */
export function skippedText(skipped: SkippedRoute): string {
  const reason = skipped.reason;
  // An offer is `range` or `real=range`: the range is what everyone else sees.
  if (reason.kind === "own-network") return t("vpn.ownNetwork", { network: skipped.network, offer: reason.offer.split("=").pop()! });
  return t("vpn.excluded", { network: skipped.network });
}

/** The networks a user typed, separated by commas or spaces. */
export function networkList(text: string): string[] {
  return text.split(/[\s,]+/).filter((network) => network.length > 0);
}
