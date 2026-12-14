<script lang="ts">
  // The VPN and Networks sections on a node's own UI (decision 0010 sections 6.3 and 7): the
  // link's VPN from `vpn.get` and the `vpn` event, the saved profiles from `profiles.list`, and
  // each change sent as `vpn.set`. A refusal is shown with its text, and the controls go back
  // to the saved settings.
  import { onMount } from "svelte";
  import { Refusal, type ControlApi } from "../lib/api/client.ts";
  import type { ProfileEntry, ProfileVpn, VpnReply } from "../lib/api/control.generated.ts";
  import Skeleton from "../lib/components/Skeleton.svelte";
  import { t } from "../lib/i18n/index.ts";
  import NetworksScreen from "../lib/screens/NetworksScreen.svelte";
  import VpnScreen from "../lib/screens/VpnScreen.svelte";

  interface Props {
    api: ControlApi;
    view: "vpn" | "networks";
    readOnly?: boolean;
  }

  let { api, view, readOnly = false }: Props = $props();

  let vpn = $state<VpnReply | null>(null);
  let entries = $state<ProfileEntry[]>([]);
  let problem = $state<string | null>(null);

  // The profile shown: the link's, else the first saved one.
  const shown = $derived(entries.find((e) => e.profile.id === vpn?.profile) ?? entries[0] ?? null);
  const profile = $derived(
    shown ? { id: shown.profile.id, name: shown.profile.name, vpn: shown.profile.vpn ?? null } : null,
  );

  /** A reply or an event, as the VPN it carries. */
  function reply(message: VpnReply & { cmd?: string; v?: number; event?: string }): VpnReply {
    const rest: Record<string, unknown> = { ...message };
    for (const key of ["cmd", "v", "event"]) delete rest[key];
    return rest as VpnReply;
  }

  function said(error: unknown): string {
    if (error instanceof Refusal) return error.text;
    return error instanceof Error ? error.message : String(error);
  }

  async function load() {
    try {
      const [list, now] = await Promise.all([api.invoke({ cmd: "profiles.list" }), api.invoke({ cmd: "vpn.get" })]);
      entries = list.profiles;
      vpn = reply(now);
    } catch (error) {
      problem = said(error);
    }
  }

  async function set(settings: ProfileVpn) {
    const target = shown;
    if (!target) return;
    problem = null;
    try {
      vpn = reply(await api.invoke({ cmd: "vpn.set", profile: target.profile.id, vpn: settings }));
      entries = entries.map((e) => (e.profile.id === target.profile.id ? { ...e, profile: { ...e.profile, vpn: settings } } : e));
    } catch (error) {
      problem = said(error);
      // Copies, so the screen puts its controls back to the saved settings.
      entries = entries.map((e) => ({ ...e }));
    }
  }

  onMount(() => {
    const stop = api.on("vpn", (event) => (vpn = reply(event)));
    void load();
    // Events come on the socket; the page works from its replies until it opens.
    api.invoke({ cmd: "watch", fleets: [] }).catch(() => {});
    return stop;
  });
</script>

{#if problem}
  <p class="problem role-danger" role="alert"><span class="mark" aria-hidden="true">○</span>{problem}</p>
{/if}
{#if vpn === null}
  <Skeleton waitingFor={t("vpnPage.waiting")} />
{:else if view === "networks"}
  <NetworksScreen {vpn} profileName={profile?.name ?? null} />
{:else}
  <VpnScreen {vpn} {profile} {readOnly} onset={set} />
{/if}

<style>
  .problem {
    display: flex;
    gap: var(--space-2);
    align-items: baseline;
    margin: 0 0 var(--space-4);
    padding: var(--space-3);
    border: var(--line-hairline) solid var(--color-danger);
    border-radius: var(--radius-card);
    background: var(--color-surface-raised);
  }
  .mark {
    color: var(--mark);
  }
</style>
