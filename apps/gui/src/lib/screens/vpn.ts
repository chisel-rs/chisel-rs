// The VPN and Networks screens' view of the control API's VpnReply (decision 0010 sections 6.3
// and 7): the status vocabulary for each state, and the sentences that say what was left out.
import type { ProfileVpn, SkippedRoute, VpnReply, VpnState } from "../api/control.generated.ts";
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

/** Each state's word: a state added to the API fails the type check here until it has one. */
const STATE_WORDS: Record<VpnState, MessageKey> = {
  off: "vpn.state.off",
  connecting: "vpn.state.connecting",
  on: "vpn.state.on",
  "nothing-to-route": "vpn.state.nothing-to-route",
  unavailable: "vpn.state.unavailable",
  refused: "vpn.state.refused",
  failed: "vpn.state.failed",
};

/** The VPN's state in words. A state from a newer server that this build lacks is unknown. */
export function stateWord(vpn: VpnReply): string {
  return t(STATE_WORDS[vpn.state] ?? "status.unknown");
}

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
