<script lang="ts">
  // The living catalogue (decision 0010 section 10): every component with its states, in the
  // theme, density and motion chosen here or in the URL. Part of the build, and the page the
  // accessibility checks run against.
  import {
    applyPreferences,
    Button,
    Card,
    Chip,
    CommandPalette,
    Dialog,
    DiffLine,
    EmptyState,
    Field,
    Inspector,
    MapEdge,
    MapMark,
    Nav,
    ROLES,
    ScopeSwitcher,
    Select,
    SentenceEditor,
    sections,
    Sheet,
    Skeleton,
    STATUSES,
    StatusBar,
    StatusMark,
    StatusRing,
    StepForm,
    Switch,
    Table,
    t,
    Toast,
    type MessageKey,
    type Preferences,
  } from "../lib/index.ts";
  import { font, space } from "../lib/tokens/scale.ts";

  interface Props {
    initial?: Preferences;
  }

  let { initial = {} }: Props = $props();

  // The toolbar starts from the URL's choice; changes go back into the URL.
  // svelte-ignore state_referenced_locally
  let theme = $state<string>(initial.theme ?? "light");
  // svelte-ignore state_referenced_locally
  let density = $state<string>(initial.density ?? "comfortable");
  // svelte-ignore state_referenced_locally
  let motion = $state<string>(initial.motion ?? "full");

  $effect(() => {
    const prefs = { theme, density, motion } as Preferences;
    applyPreferences(prefs);
    const url = new URL(location.href);
    url.searchParams.set("theme", theme);
    url.searchParams.set("density", density);
    url.searchParams.set("motion", motion);
    history.replaceState(null, "", url);
  });

  const ENTRIES = [
    "tokens",
    "button",
    "switch",
    "field",
    "select",
    "chip",
    "status-mark",
    "status-ring",
    "diff-line",
    "toast",
    "skeleton",
    "empty-state",
    "card",
    "table",
    "sentence-editor",
    "map",
    "inspector",
    "dialog",
    "sheet",
    "step-form",
    "shell",
  ] as const;
  const title = (entry: (typeof ENTRIES)[number]) => t(`entry.${entry}` as MessageKey);

  let autoConnect = $state(true);
  let dialogOpen = $state(false);
  let sheetOpen = $state(false);
  let paletteOpen = $state(false);
  let scope = $state("local");
  let chips = $state(["eu", "drifted"]);

  const nodes = [
    { id: "a", name: "gw-a", address: "10.20.0.1", rtt: 4, status: t("status.up") },
    { id: "b", name: "gw-b", address: "10.20.0.2", rtt: 38, status: t("status.degraded") },
    { id: "c", name: "gw-c", address: "10.20.0.3", rtt: 12, status: t("status.unknown") },
  ];
</script>

<header class="masthead">
  <div class="intro">
    <h1>{t("catalogue.title")}</h1>
    <p class="lede">{t("catalogue.lede")}</p>
  </div>
  <div class="toolbar">
    <Select
      label={t("catalogue.theme")}
      bind:value={theme}
      options={[
        { value: "light", label: t("catalogue.themeLight") },
        { value: "dark", label: t("catalogue.themeDark") },
        { value: "light-hc", label: t("catalogue.themeLightHc") },
        { value: "dark-hc", label: t("catalogue.themeDarkHc") },
      ]}
    />
    <Select
      label={t("catalogue.density")}
      bind:value={density}
      options={[
        { value: "comfortable", label: t("catalogue.comfortable") },
        { value: "compact", label: t("catalogue.compact") },
      ]}
    />
    <Select
      label={t("catalogue.motion")}
      bind:value={motion}
      options={[
        { value: "full", label: t("catalogue.motionFull") },
        { value: "reduce", label: t("catalogue.motionReduce") },
      ]}
    />
  </div>
</header>

<main class="catalogue">
  <nav class="contents" aria-label={t("catalogue.contents")}>
    <ul>
      {#each ENTRIES as entry (entry)}
        <li><a href="#{entry}">{title(entry)}</a></li>
      {/each}
    </ul>
  </nav>

  <div class="entries">
    <section id="tokens" data-catalogue-entry="tokens" aria-labelledby="tokens-title">
      <h2 id="tokens-title">{title("tokens")}</h2>
      <h3>{t("catalogue.colour")}</h3>
      <ul class="swatches">
        {#each ROLES as role (role)}
          <li><span class="swatch" style:background="var(--color-{role})"></span><code>{role}</code></li>
        {/each}
      </ul>
      <h3>{t("catalogue.categorical")}</h3>
      <ul class="swatches">
        {#each { length: 8 }, i (i)}
          <li><span class="swatch" style:background="var(--cat-{i + 1})"></span><code>{`cat-${i + 1}`}</code></li>
        {/each}
      </ul>
      <h3>{t("catalogue.type")}</h3>
      <ul class="type-scale">
        {#each Object.keys(font.size) as size (size)}
          <li>
            <code>{size}</code>
            <span style:font-size="var(--font-size-{size})">{t("catalogue.sample")}</span>
          </li>
        {/each}
      </ul>
      <h3>{t("catalogue.space")}</h3>
      <ul class="space-scale">
        {#each Object.keys(space) as step (step)}
          <li><code>{`space-${step}`}</code><span class="bar" style:inline-size="var(--space-{step})"></span></li>
        {/each}
      </ul>
    </section>

    <section id="button" data-catalogue-entry="button" aria-labelledby="button-title">
      <h2 id="button-title">{title("button")}</h2>
      <div class="states">
        <span class="state-label">{t("catalogue.rest")}</span>
        <div class="row">
          <Button label={t("catalogue.primary")} variant="primary" />
          <Button label={t("catalogue.secondary")} />
          <Button label={t("catalogue.quiet")} variant="quiet" icon="⧉" />
          <Button label={t("catalogue.destructive")} variant="destructive" />
          <Button label={t("shell.settings")} icon="⚙" iconOnly variant="quiet" />
        </div>
        <span class="state-label">{t("catalogue.busy")}</span>
        <div class="row">
          <Button label={t("catalogue.primary")} variant="primary" busy />
          <Button label={t("catalogue.secondary")} busy />
        </div>
        <span class="state-label">{t("catalogue.disabled")}</span>
        <div class="row">
          <Button label={t("catalogue.primary")} variant="primary" disabled />
          <Button label={t("catalogue.secondary")} disabled />
          <Button label={t("catalogue.destructive")} variant="destructive" disabled />
        </div>
      </div>
    </section>

    <section id="switch" data-catalogue-entry="switch" aria-labelledby="switch-title">
      <h2 id="switch-title">{title("switch")}</h2>
      <div class="row">
        <Switch label={t("catalogue.autoConnect")} bind:checked={autoConnect} />
        <Switch label={t("section.vpn")} checked={false} />
        <Switch label={t("catalogue.disabled")} checked disabled />
      </div>
    </section>

    <section id="field" data-catalogue-entry="field" aria-labelledby="field-title">
      <h2 id="field-title">{title("field")}</h2>
      <div class="stack">
        <Field label={t("catalogue.serverUrl")} value="https://hub.example:8443" help={t("catalogue.serverUrlHelp")} mono />
        <Field label={t("demo.port")} value="70000" help={t("catalogue.portHelp")} error={t("catalogue.portError")} mono />
        <Field label={t("catalogue.cidr")} value="10.20.0.0/16" mono disabled />
      </div>
    </section>

    <section id="select" data-catalogue-entry="select" aria-labelledby="select-title">
      <h2 id="select-title">{title("select")}</h2>
      <Select
        label={t("catalogue.mode")}
        value="l3"
        options={[
          { value: "stream", label: t("catalogue.modeStream") },
          { value: "l3", label: t("catalogue.modeL3") },
        ]}
      />
    </section>

    <section id="chip" data-catalogue-entry="chip" aria-labelledby="chip-title">
      <h2 id="chip-title">{title("chip")}</h2>
      <div class="row">
        <Chip label="eu-west" />
        <Chip label="gateway" />
        {#each chips as chip (chip)}
          <Chip key={t("catalogue.region")} label={chip} onremove={() => (chips = chips.filter((c) => c !== chip))} />
        {/each}
      </div>
    </section>

    <section id="status-mark" data-catalogue-entry="status-mark" aria-labelledby="status-mark-title">
      <h2 id="status-mark-title">{title("status-mark")}</h2>
      <div class="row">
        {#each STATUSES as status (status)}
          <StatusMark {status} />
        {/each}
      </div>
      <div class="row">
        <StatusMark status="up" label={t("statusbar.links", { count: 3 })} />
        <StatusMark status="degraded" label={t("demo.vpn")} />
      </div>
    </section>

    <section id="status-ring" data-catalogue-entry="status-ring" aria-labelledby="status-ring-title">
      <h2 id="status-ring-title">{title("status-ring")}</h2>
      <div class="row">
        <StatusRing value={0.4} label={t("catalogue.wave")} />
        <StatusRing label={t("catalogue.asking")} />
      </div>
    </section>

    <section id="diff-line" data-catalogue-entry="diff-line" aria-labelledby="diff-line-title">
      <h2 id="diff-line-title">{title("diff-line")}</h2>
      <div class="stack tight">
        <DiffLine kind="add" text={t("catalogue.diffAdd")} />
        <DiffLine kind="change" text={t("catalogue.diffChange")} />
        <DiffLine kind="remove" text={t("catalogue.diffRemove")} />
      </div>
    </section>

    <section id="toast" data-catalogue-entry="toast" aria-labelledby="toast-title">
      <h2 id="toast-title">{title("toast")}</h2>
      <div class="stack">
        <Toast kind="ok" message={t("catalogue.toastOk")} ondismiss={() => {}} />
        <Toast kind="warn" message={t("catalogue.toastWarn")} actionLabel={t("catalogue.review")} onaction={() => {}} />
        <Toast kind="danger" message={t("catalogue.toastDanger")} actionLabel={t("catalogue.retry")} onaction={() => {}} />
        <Toast kind="info" message={t("catalogue.toastInfo")} />
      </div>
    </section>

    <section id="skeleton" data-catalogue-entry="skeleton" aria-labelledby="skeleton-title">
      <h2 id="skeleton-title">{title("skeleton")}</h2>
      <Skeleton rows={3} waitingFor={t("catalogue.asking")} />
    </section>

    <section id="empty-state" data-catalogue-entry="empty-state" aria-labelledby="empty-state-title">
      <h2 id="empty-state-title">{title("empty-state")}</h2>
      <div class="frame">
        <EmptyState title={t("demo.noLinks")} body={t("demo.noLinksBody")} actionLabel={t("demo.newLink")} level={3} />
      </div>
    </section>

    <section id="card" data-catalogue-entry="card" aria-labelledby="card-title">
      <h2 id="card-title">{title("card")}</h2>
      <div class="cards">
        <Card title={t("catalogue.cardTitle")} subtitle={t("catalogue.cardBody")} status="up" />
        <Card title={nodes[1]!.name} subtitle={t("demo.gwB")} status="degraded" />
      </div>
    </section>

    <section id="table" data-catalogue-entry="table" aria-labelledby="table-title">
      <h2 id="table-title">{title("table")}</h2>
      <Table
        caption={t("demo.nodes")}
        selectable
        columns={[
          { key: "name", label: t("demo.name"), sortable: true },
          { key: "address", label: t("demo.address"), mono: true },
          { key: "rtt", label: t("demo.rtt"), sortable: true, numeric: true },
          { key: "status", label: t("demo.status") },
        ]}
        rows={nodes}
      />
    </section>

    <section id="sentence-editor" data-catalogue-entry="sentence-editor" aria-labelledby="sentence-editor-title">
      <h2 id="sentence-editor-title">{title("sentence-editor")}</h2>
      <SentenceEditor
        label={t("demo.grant")}
        parts={[
          { kind: "choice", id: "who", label: t("demo.who"), value: "ops", options: ["ops", "dev", "ci"] },
          { kind: "text", text: t("demo.mayReach") },
          { kind: "choice", id: "what", label: t("demo.what"), value: "db", options: ["db", "web", "bastion"] },
          { kind: "text", text: t("demo.onPort") },
          { kind: "choice", id: "port", label: t("demo.port"), value: "5432", options: ["5432", "443", "22"] },
        ]}
      />
    </section>

    <section id="map" data-catalogue-entry="map" aria-labelledby="map-title">
      <h2 id="map-title">{title("map")}</h2>
      <svg class="map" viewBox="0 0 360 160" role="group" aria-label={t("catalogue.mapLabel")}>
        <MapEdge from={[40, 80]} to={[180, 40]} status="up" label={t("catalogue.edgeLabel", { from: "gw-a", to: "gw-b" })} />
        <MapEdge from={[40, 80]} to={[180, 120]} status="degraded" label={t("catalogue.edgeLabel", { from: "gw-a", to: "gw-c" })} />
        <MapEdge from={[180, 40]} to={[300, 80]} status="down" label={t("catalogue.edgeLabel", { from: "gw-b", to: "gw-d" })} />
        <MapMark x={40} y={80} label="gw-a" status="up" group={1} />
        <MapMark x={180} y={40} label="gw-b" status="degraded" group={2} />
        <MapMark x={180} y={120} label="gw-c" status="unknown" group={2} />
        <MapMark x={300} y={80} label="gw-d" status="down" group={3} />
      </svg>
    </section>

    <section id="inspector" data-catalogue-entry="inspector" aria-labelledby="inspector-title">
      <h2 id="inspector-title">{title("inspector")}</h2>
      <div class="frame inspector-frame">
        <Inspector title={nodes[0]!.name} subtitle={t("demo.node")} onclose={() => {}}>
          <StatusMark status="up" label={t("demo.lastReport")} />
          <Switch label={t("catalogue.autoConnect")} checked />
        </Inspector>
      </div>
    </section>

    <section id="dialog" data-catalogue-entry="dialog" aria-labelledby="dialog-title">
      <h2 id="dialog-title">{title("dialog")}</h2>
      <Button label={t("catalogue.openDialog")} onclick={() => (dialogOpen = true)} />
      <Dialog open={dialogOpen} title={t("catalogue.dialogTitle")} onclose={() => (dialogOpen = false)}>
        <p>{t("catalogue.dialogBody")}</p>
        {#snippet actions()}
          <Button label={t("catalogue.cancel")} onclick={() => (dialogOpen = false)} />
          <Button label={t("catalogue.destructive")} variant="destructive" onclick={() => (dialogOpen = false)} />
        {/snippet}
      </Dialog>
    </section>

    <section id="sheet" data-catalogue-entry="sheet" aria-labelledby="sheet-title">
      <h2 id="sheet-title">{title("sheet")}</h2>
      <Button label={t("catalogue.openSheet")} onclick={() => (sheetOpen = true)} />
      <Sheet open={sheetOpen} title={t("catalogue.sheetTitle")} onclose={() => (sheetOpen = false)}>
        <p>{t("catalogue.sheetBody")}</p>
        {#snippet actions()}
          <Button label={t("catalogue.apply")} variant="primary" onclick={() => (sheetOpen = false)} />
        {/snippet}
      </Sheet>
    </section>

    <section id="step-form" data-catalogue-entry="step-form" aria-labelledby="step-form-title">
      <h2 id="step-form-title">{title("step-form")}</h2>
      <div class="frame phone">
        <StepForm
          steps={[
            {
              id: "identity",
              title: t("demo.identity"),
              fields: [
                { id: "name", label: t("demo.name"), value: "gw-a" },
                { id: "labels", label: t("demo.labels"), value: "eu-west, gateway" },
              ],
            },
            { id: "links", title: t("section.links"), fields: [{ id: "server", label: t("demo.server"), value: "https://hub.example:8443", mono: true }] },
          ]}
        />
      </div>
    </section>

    <section id="shell" data-catalogue-entry="shell" aria-labelledby="shell-title">
      <h2 id="shell-title">{title("shell")}</h2>
      <div class="row">
        <ScopeSwitcher
          scopes={[
            { id: "local", label: t("shell.thisDevice") },
            { id: "gw-a", label: "gw-a" },
            { id: "gw-b", label: "gw-b" },
          ]}
          current={scope}
          onchange={(id) => (scope = id)}
        />
        <Button label={t("shell.search")} icon="⌕" onclick={() => (paletteOpen = true)} />
        <a href="./index.html">{t("catalogue.openShell")}</a>
      </div>
      <div class="frame nav-frame">
        <Nav sections={sections({ extended: true, fleet: true })} current="nodes" />
      </div>
      <div class="frame">
        <StatusBar
          items={[
            { id: "links", status: "up", label: t("statusbar.links", { count: 3 }) },
            { id: "vpn", status: "degraded", label: t("demo.vpn") },
          ]}
          traffic={t("demo.traffic")}
          draftEdits={4}
        />
      </div>
      <CommandPalette
        open={paletteOpen}
        commands={[
          { id: "new-link", label: t("demo.cmdNewLink"), group: t("demo.groupLinks") },
          { id: "add-mapping", label: t("demo.cmdAddMapping"), group: t("demo.groupLinks") },
          { id: "rollback", label: t("demo.cmdRollback"), group: t("demo.groupFleet") },
        ]}
        onclose={() => (paletteOpen = false)}
      />
    </section>
  </div>
</main>

<style>
  .masthead {
    display: flex;
    flex-wrap: wrap;
    align-items: end;
    justify-content: space-between;
    gap: var(--space-4) var(--space-6);
    padding: var(--space-6) var(--space-5) var(--space-5);
    border-block-end: var(--line-hairline) solid var(--color-border);
  }
  .intro {
    display: grid;
    gap: var(--space-2);
  }
  .lede {
    max-inline-size: var(--measure);
    margin: 0;
    color: var(--color-text-muted);
  }
  .toolbar {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-3);
  }
  .catalogue {
    display: grid;
    gap: var(--space-6);
    padding: var(--space-5);
  }
  .contents ul {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-1) var(--space-3);
    margin: 0;
    padding: 0;
    list-style: none;
  }
  .contents a {
    display: inline-flex;
    align-items: center;
    min-block-size: var(--size-target);
  }
  .entries {
    display: grid;
    gap: var(--space-7);
  }
  section {
    display: grid;
    gap: var(--space-4);
    scroll-margin-block-start: var(--space-4);
  }
  h2 {
    margin: 0;
    padding-block-end: var(--space-2);
    border-block-end: var(--line-hairline) solid var(--color-border);
    font-size: var(--font-size-section);
    font-weight: var(--weight-medium);
  }
  h3 {
    margin: 0;
    color: var(--color-text-muted);
    font-size: var(--font-size-caption);
    font-weight: var(--weight-medium);
  }
  .row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-3);
  }
  .states {
    display: grid;
    grid-template-columns: auto 1fr;
    align-items: center;
    gap: var(--space-3) var(--space-4);
  }
  .state-label {
    color: var(--color-text-muted);
    font-size: var(--font-size-caption);
  }
  .stack {
    display: grid;
    gap: var(--space-4);
  }
  .stack.tight {
    gap: var(--space-1);
  }
  .swatches {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(calc(var(--space-8) * 3), 1fr));
    gap: var(--space-2) var(--space-4);
    margin: 0;
    padding: 0;
    list-style: none;
  }
  .swatches li {
    display: flex;
    align-items: center;
    gap: var(--space-2);
  }
  .swatch {
    inline-size: var(--space-5);
    block-size: var(--space-5);
    border: var(--line-hairline) solid var(--color-border);
    border-radius: var(--radius-control);
  }
  code {
    font-size: var(--font-size-caption);
  }
  .type-scale,
  .space-scale {
    display: grid;
    gap: var(--space-2);
    margin: 0;
    padding: 0;
    list-style: none;
  }
  .type-scale li,
  .space-scale li {
    display: grid;
    grid-template-columns: calc(var(--space-8) * 1.5) 1fr;
    align-items: baseline;
    gap: var(--space-3);
  }
  .space-scale li {
    align-items: center;
  }
  .bar {
    block-size: var(--space-3);
    border-radius: var(--radius-control);
    background: var(--color-accent);
  }
  .cards {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(calc(var(--space-8) * 4), 1fr));
    gap: var(--space-4);
  }
  .frame {
    border: var(--line-hairline) solid var(--color-border);
    border-radius: var(--radius-card);
    overflow: hidden;
  }
  .inspector-frame {
    max-inline-size: calc(var(--space-8) * 5.5);
  }
  .nav-frame {
    max-inline-size: calc(var(--space-8) * 3.5);
  }
  .phone {
    max-inline-size: calc(var(--space-8) * 6);
    padding: var(--space-4);
  }
  .map {
    inline-size: 100%;
    max-inline-size: calc(var(--space-8) * 9);
    border-radius: var(--radius-card);
    background: var(--color-surface-sunken);
  }
</style>
