// The chisel-rs GUI frontend package: the design system and the shell, for the control plane
// (decision 0023) and, later, the desktop, node-served and phone shells (decision 0010).
import "./styles/tokens.css";
import "./styles/base.css";

export { default as Button } from "./components/Button.svelte";
export { default as Card } from "./components/Card.svelte";
export { default as Chip } from "./components/Chip.svelte";
export { default as Dialog } from "./components/Dialog.svelte";
export { default as DiffLine } from "./components/DiffLine.svelte";
export { default as EmptyState } from "./components/EmptyState.svelte";
export { default as Field } from "./components/Field.svelte";
export { default as Inspector } from "./components/Inspector.svelte";
export { default as MapEdge } from "./components/MapEdge.svelte";
export { default as MapMark } from "./components/MapMark.svelte";
export { default as Select } from "./components/Select.svelte";
export { default as SentenceEditor } from "./components/SentenceEditor.svelte";
export { default as Sheet } from "./components/Sheet.svelte";
export { default as Skeleton } from "./components/Skeleton.svelte";
export { default as StatusMark } from "./components/StatusMark.svelte";
export { default as StatusRing } from "./components/StatusRing.svelte";
export { default as Switch } from "./components/Switch.svelte";
export { default as Table } from "./components/Table.svelte";
export { default as Toast } from "./components/Toast.svelte";
export { STATUSES, statusLook, type Status } from "./components/status.ts";

export { default as CommandPalette } from "./shell/CommandPalette.svelte";
export { default as Nav } from "./shell/Nav.svelte";
export { default as ScopeSwitcher } from "./shell/ScopeSwitcher.svelte";
export { default as Shell } from "./shell/Shell.svelte";
export { default as StatusBar } from "./shell/StatusBar.svelte";
export { default as StepForm } from "./shell/StepForm.svelte";
export { filterCommands, type Command } from "./shell/commands.ts";
export { sections, type Section } from "./shell/sections.ts";

export { t, setLocale, direction, type MessageKey } from "./i18n/index.ts";
export { apply as applyPreferences, applyLocale, fromSearch, type Preferences } from "./preferences.ts";
export { THEMES, ROLES, themes, type ThemeName, type Role } from "./tokens/themes.ts";

// The control API's types, generated from the Rust crate chisel-rs-app (crs-jnep.4).
export type * from "./api/control.generated.ts";

// The control API client over the web transport (crs-jnep.32).
export {
  API_VERSION,
  ControlApi,
  MAX_MESSAGE,
  Refusal,
  TransportError,
  type Command as ControlCommand,
  type CommandName,
  type CommandTransport,
  type ControlApiOptions,
  type EventKind,
  type EventOf,
  type OpenSocket,
  type ReplyTo,
  type RetryReason,
  type Socket,
  type SocketHandlers,
  type SocketState,
  type TransportErrorKind,
} from "./api/client.ts";
export {
  CONTROL_PATH,
  EVENTS_PATH,
  NODE_API_PATH,
  NODE_EVENTS_PATH,
  UI_CREDENTIAL_PROTOCOL,
  UI_PROTOCOL,
  httpCommands,
  launchCredential,
  webSocketEvents,
  type Fetch,
  type LaunchPage,
  type MakeSocket,
} from "./api/transport.ts";
