<script lang="ts">
  // The Networks screen (decision 0010 sections 6.3 and 7): the networks this node can reach
  // through its link, and the ones it offers, each translated offer with its real range beside
  // the range everyone else sees, and the server's decision on each.
  import type { OfferDecision, VpnReply } from "../api/control.generated.ts";
  import EmptyState from "../components/EmptyState.svelte";
  import Table from "../components/Table.svelte";
  import { t } from "../i18n/index.ts";

  interface Props {
    vpn: VpnReply;
    /** The name of the link the networks are reached through. */
    profileName: string | null;
  }

  let { vpn, profileName }: Props = $props();
  const id = $props.id();

  const DECISIONS: Record<OfferDecision, string> = {
    pending: t("networks.decision.pending"),
    accepted: t("networks.decision.accepted"),
    refused: t("networks.decision.refused"),
  };

  const reachable = $derived(
    vpn.routes.map((route) => ({ id: route, network: route, through: profileName ?? t("networks.thisLink") })),
  );
  const offered = $derived(
    vpn.offers.map((offer) => ({
      id: offer.offer,
      network: offer.network,
      real: offer.real ?? t("networks.sameRange"),
      decision: DECISIONS[offer.state] ?? offer.state,
      why:
        offer.code && offer.reason
          ? t("networks.whyCode", { code: offer.code, reason: offer.reason })
          : (offer.reason ?? ""),
    })),
  );
</script>

<div class="screen">
  <h1>{t("networks.title")}</h1>
  {#if reachable.length === 0 && offered.length === 0}
    <EmptyState title={t("networks.emptyTitle")} body={t("networks.emptyBody")} />
  {:else}
    <section class="block" aria-labelledby="{id}-reachable">
      <h2 id="{id}-reachable">{t("networks.reachable")}</h2>
      <Table
        caption={t("networks.reachableCaption")}
        captionHidden
        columns={[
          { key: "network", label: t("networks.network"), mono: true, sortable: true },
          { key: "through", label: t("networks.through") },
        ]}
        rows={reachable}
      />
    </section>
    <section class="block" aria-labelledby="{id}-offered">
      <h2 id="{id}-offered">{t("networks.offered")}</h2>
      <Table
        caption={t("networks.offeredCaption")}
        captionHidden
        columns={[
          { key: "network", label: t("networks.seenAs"), mono: true, sortable: true },
          { key: "real", label: t("networks.real"), mono: true },
          { key: "decision", label: t("networks.decision") },
          { key: "why", label: t("networks.why") },
        ]}
        rows={offered}
      />
    </section>
  {/if}
</div>

<style>
  .screen {
    display: grid;
    gap: var(--space-5);
  }
  h1 {
    margin: 0;
    font-size: var(--font-size-screen);
    font-weight: var(--weight-semibold);
  }
  h2 {
    margin: 0;
    font-size: var(--font-size-section);
    font-weight: var(--weight-medium);
  }
  .block {
    display: grid;
    gap: var(--space-3);
  }
</style>
