// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors
import "./app.css";
import { mount } from "svelte";
import App from "./App.svelte";
import { inWails } from "./lib/api";

if (!inWails) document.documentElement.classList.add("browser");

export default mount(App, { target: document.getElementById("app")! });
