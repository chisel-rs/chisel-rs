// The shell page: what the control plane serves first, and a node's own UI (`chisel ui`) in a
// build in node mode, with sample content until the views of slice C4 replace it.
import { mount } from "svelte";
import { applyLocale, applyPreferences, fromSearch } from "../lib/index.ts";
import App from "./App.svelte";
import { boot, shellOf } from "./boot.ts";

// First, before anything else reads the URL: a node's page takes its credential out of it.
const booted = boot(shellOf(import.meta.env.MODE));
applyLocale("en");
applyPreferences(fromSearch(location.search));
mount(App, { target: document.getElementById("app")!, props: { booted } });
