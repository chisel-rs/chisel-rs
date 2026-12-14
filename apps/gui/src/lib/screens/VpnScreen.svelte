<script lang="ts">
  // The VPN screen (decision 0010 sections 6.3 and 7): on or off, the mode, what goes through
  // and what was left out and why, DNS, and the routes the user chose. It changes nothing
  // itself: each change is the profile's settings, sent with `onset`, and the screen shows the
  // VPN as the engine reports it. Everything the server said is shown as text.
  import type { ProfileVpn, VpnReply } from "../api/control.generated.ts";
  import Button from "../components/Button.svelte";
  import EmptyState from "../components/EmptyState.svelte";
  import Field from "../components/Field.svelte";
  import StatusMark from "../components/StatusMark.svelte";
  import Switch from "../components/Switch.svelte";
  import { t } from "../i18n/index.ts";
  import { NO_VPN, networkList, skippedText, stateWord, vpnStatus } from "./vpn.ts";

  interface Props {
    vpn: VpnReply;
    /** The profile whose VPN this is; `null` when there is none to route through. */
    profile: { id: string; name: string; vpn: ProfileVpn | null } | null;
    /** A page that only looks: every control is disabled. */
    readOnly?: boolean;
    onset?: (vpn: ProfileVpn) => void;
  }

  let { vpn, profile, readOnly = false, onset }: Props = $props();
  const id = $props.id();

  const settings = $derived(profile?.vpn ?? NO_VPN);
  // Each control shows the saved setting until the page hands a new profile (the saved one, or
  // the same after a refusal), which puts every control back to it.
  let on = $derived((profile?.vpn ?? NO_VPN).on);
  let mode = $derived((profile?.vpn ?? NO_VPN).mode);
  let include = $derived((profile?.vpn ?? NO_VPN).include.join(", "));
  let exclude = $derived((profile?.vpn ?? NO_VPN).exclude.join(", "));

  const MODES = ["packets", "streams"] as const;
  const modeWord = (m: ProfileVpn["mode"]) => t(m === "packets" ? "vpn.mode.packets" : "vpn.mode.streams");
</script>

{#if profile === null}
  <EmptyState title={t("vpn.noLinkTitle")} body={t("vpn.noLinkBody")} />
{:else}
  <div class="screen">
    <header class="head">
      <h1>{t("vpn.title")}</h1>
      <StatusMark status={vpnStatus(vpn)} label={stateWord(vpn)} />
    </header>
    {#if readOnly}
      <p class="muted">{t("vpn.readOnly")}</p>
    {/if}

    <div class="controls">
      <Switch
        label={t("vpn.switch")}
        bind:checked={on}
        disabled={readOnly}
        onchange={(checked) => onset?.({ ...settings, on: checked })}
      />
      <fieldset class="mode" disabled={readOnly} aria-describedby="{id}-mode-help">
        <legend>{t("vpn.mode")}</legend>
        {#each MODES as choice (choice)}
          <label class="choice">
            <input
              type="radio"
              name="{id}-mode"
              value={choice}
              bind:group={mode}
              onchange={() => onset?.({ ...settings, mode: choice })}
            />
            {modeWord(choice)}
          </label>
        {/each}
        <p id="{id}-mode-help" class="muted help">{t("vpn.modeHelp")}</p>
      </fieldset>
    </div>

    {#if vpn.fallback}
      <p class="notice role-warn" role="status" aria-label={t("vpn.fallbackTitle")}>
        <span class="mark" aria-hidden="true">◐</span>
        {vpn.fallback}
      </p>
    {/if}
    {#if vpn.reason}
      <p class="notice role-danger"><span class="mark" aria-hidden="true">○</span>{t("vpn.reason", { reason: vpn.reason })}</p>
    {/if}

    <p class="facts">
      <span>{t("vpn.through", { profile: profile.name })}</span>
      {#if vpn.mode}<span>{t("vpn.carrying", { mode: modeWord(vpn.mode) })}</span>{/if}
      {#if vpn.address4}<span class="mono">{t("vpn.address", { address: vpn.address4 })}</span>{/if}
      {#if vpn.address6}<span class="mono">{t("vpn.address", { address: vpn.address6 })}</span>{/if}
      {#if vpn.mtu !== null}<span>{t("vpn.mtu", { mtu: vpn.mtu })}</span>{/if}
    </p>

    <section class="block" aria-labelledby="{id}-routed">
      <h2 id="{id}-routed">{t("vpn.routed")}</h2>
      {#if vpn.routes.length === 0 && vpn.skipped.length === 0}
        <p class="muted">{t("vpn.noRoutes")}</p>
      {/if}
      <ul class="list">
        {#each vpn.routes as route (route)}
          <li class="mono"><span class="mark role-ok" aria-hidden="true">●</span>{route}</li>
        {/each}
        {#each vpn.skipped as skipped (skipped.network + skipped.overlaps)}
          <li><span class="mark role-warn" aria-hidden="true">◐</span>{skippedText(skipped)}</li>
        {/each}
      </ul>
    </section>

    {#if vpn.dns.length > 0 || vpn.split.length > 0 || vpn.socks}
      <section class="block" aria-labelledby="{id}-dns">
        <h2 id="{id}-dns">{t("vpn.dns")}</h2>
        <ul class="list">
          {#if vpn.dns.length > 0}<li class="mono">{t("vpn.dnsAll", { resolvers: vpn.dns.join(", ") })}</li>{/if}
          {#each vpn.split as split (split.domain)}
            <li class="mono">{t("vpn.dnsSplit", { resolvers: split.resolvers.join(", "), domain: split.domain })}</li>
          {/each}
          {#if vpn.socks}<li class="mono">{t("vpn.socks", { address: vpn.socks })}</li>{/if}
        </ul>
      </section>
    {/if}

    <section class="block" aria-labelledby="{id}-routes">
      <h2 id="{id}-routes">{t("vpn.routes")}</h2>
      <Field label={t("vpn.include")} help={t("vpn.includeHelp")} mono disabled={readOnly} bind:value={include} />
      <Field label={t("vpn.exclude")} help={t("vpn.excludeHelp")} mono disabled={readOnly} bind:value={exclude} />
      <div>
        <Button
          label={t("vpn.saveRoutes")}
          disabled={readOnly}
          onclick={() => onset?.({ ...settings, include: networkList(include), exclude: networkList(exclude) })}
        />
      </div>
    </section>
  </div>
{/if}

<style>
  .screen {
    display: grid;
    gap: var(--space-5);
    max-inline-size: var(--measure);
  }
  .head {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    gap: var(--space-4);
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
  .controls {
    display: grid;
    gap: var(--space-4);
  }
  .mode {
    display: grid;
    gap: var(--space-2);
    margin: 0;
    padding: 0;
    border: 0;
  }
  legend {
    padding: 0;
    font-weight: var(--weight-medium);
  }
  .choice {
    display: inline-flex;
    align-items: center;
    gap: var(--space-2);
    min-block-size: var(--size-target);
  }
  input[type="radio"] {
    accent-color: var(--color-accent);
  }
  .mode:disabled .choice {
    opacity: 0.5;
  }
  .help {
    margin: 0;
    font-size: var(--font-size-caption);
  }
  .notice {
    display: flex;
    gap: var(--space-2);
    align-items: baseline;
    margin: 0;
    padding: var(--space-3);
    border: var(--line-hairline) solid var(--color-border);
    border-radius: var(--radius-card);
    background: var(--color-surface-raised);
  }
  .mark {
    color: var(--mark);
    padding-inline-end: var(--space-2);
  }
  .facts {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2) var(--space-4);
    margin: 0;
    color: var(--color-text-muted);
  }
  .block {
    display: grid;
    gap: var(--space-3);
  }
  .list {
    display: grid;
    gap: var(--space-1);
    margin: 0;
    padding: 0;
    list-style: none;
  }
  .mono {
    font-family: var(--font-mono);
  }
  .muted {
    margin: 0;
    color: var(--color-text-muted);
  }
</style>
