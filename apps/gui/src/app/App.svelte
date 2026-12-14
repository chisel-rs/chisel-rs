<script lang="ts">
  import { Button, Card, EmptyState, Inspector, Shell, StatusMark, t, type Command } from "../lib/index.ts";
  import { sections } from "../lib/shell/sections.ts";
  import type { Booted } from "./boot.ts";
  import VpnPage from "./VpnPage.svelte";

  interface Props {
    /** What the page booted into: the control plane's, unless told otherwise. */
    booted?: Booted;
  }

  let { booted = { shell: "control-plane" } }: Props = $props();

  let current = $state("home");
  let selected = $state<string | null>("gw-a");

  // A node's own UI: its API, and whether a saved link runs extended mode (Networks appears).
  // Booting calls nothing; the shell looks at the saved links when the user moves.
  const api = $derived(booted.shell === "node" ? booted.api : null);
  let extended = $state(false);

  async function look() {
    if (!api) return;
    try {
      const list = await api.invoke({ cmd: "profiles.list" });
      extended = list.profiles.some((entry) => entry.profile.extended);
    } catch {
      // The screens say what went wrong; the sections stay as they were.
    }
  }

  function navigate(id: string) {
    current = id;
    void look();
  }

  const commands: Command[] = [
    { id: "new-link", label: t("demo.cmdNewLink"), group: t("demo.groupLinks") },
    { id: "add-mapping", label: t("demo.cmdAddMapping"), group: t("demo.groupLinks") },
    { id: "vpn-off", label: t("demo.cmdVpnOff"), group: t("demo.groupVpn") },
    { id: "rollback", label: t("demo.cmdRollback"), group: t("demo.groupFleet") },
    { id: "theme", label: t("demo.cmdTheme"), group: t("demo.groupView") },
  ];

  const nodes = [
    { id: "gw-a", status: "up", subtitle: t("demo.gwA") },
    { id: "gw-b", status: "degraded", subtitle: t("demo.gwB") },
    { id: "gw-c", status: "unknown", subtitle: t("demo.gwC") },
  ] as const;

  function run(command: Command) {
    if (command.id === "theme") {
      const root = document.documentElement;
      const dark = root.dataset.theme ? root.dataset.theme.startsWith("dark") : matchMedia("(prefers-color-scheme: dark)").matches;
      root.dataset.theme = dark ? "light" : "dark";
    }
  }
</script>

{#if booted.shell === "node" && booted.api === null}
  <main>
    <EmptyState title={t("app.launchAgainTitle")} body={t("app.launchAgainBody")} level={2} />
  </main>
{:else}
  <Shell
    {current}
    {commands}
    sections={sections({ extended })}
    status={[
      { id: "links", status: "up", label: t("statusbar.links", { count: 3 }) },
      { id: "vpn", status: "up", label: t("demo.vpn") },
    ]}
    traffic={t("demo.traffic")}
    draftEdits={4}
    onnavigate={navigate}
    onrun={run}
    inspector={selected ? inspector : undefined}
  >
    {#if api && (current === "vpn" || current === "networks")}
      {#key current}
        <VpnPage {api} view={current} />
      {/key}
    {:else if current === "links"}
      <EmptyState title={t("demo.noLinks")} body={t("demo.noLinksBody")} actionLabel={t("demo.newLink")} />
    {:else}
      <div class="screen">
        <h1>{t("demo.homeTitle")}</h1>
        <p class="lede">{t("demo.homeBody")}</p>
        <div class="cards">
          {#each nodes as node (node.id)}
            <div class="card-slot" class:selected={selected === node.id}>
              <Card title={node.id} subtitle={node.subtitle} status={node.status} level={2}>
                <div><Button label={t("demo.open", { name: node.id })} variant="quiet" onclick={() => (selected = node.id)} /></div>
              </Card>
            </div>
          {/each}
        </div>
      </div>
    {/if}
  </Shell>
{/if}

{#snippet inspector()}
  <Inspector title={selected ?? ""} subtitle={t("demo.node")} onclose={() => (selected = null)}>
    <StatusMark status="up" label={t("demo.lastReport")} />
    <p class="muted">{t("demo.inspectorBody")}</p>
  </Inspector>
{/snippet}

<style>
  .screen {
    display: grid;
    gap: var(--space-4);
  }
  .lede,
  .muted {
    margin: 0;
    color: var(--color-text-muted);
  }
  .cards {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(calc(var(--space-8) * 3.5), 1fr));
    gap: var(--space-4);
  }
  .card-slot.selected :global(.card) {
    border-color: var(--color-accent);
  }
</style>
