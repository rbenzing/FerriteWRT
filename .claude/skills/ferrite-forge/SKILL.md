---
name: ferrite-forge
description: Add FerriteWRT support for a router that OpenWrt already supports. Creates boards/<profile>.toml, build/openwrt/<profile>.diffconfig, a kernel-<target>.fragment when the OpenWrt target is new, and registers the board, then validates everything. Use whenever someone wants to add, port, support or bring up a new router, board or device in FerriteWRT, names a router model or an OpenWrt profile (like glinet_gl-mt6000 or xiaomi_ax3000t) in that context, or asks whether a router can run FerriteWRT, even if they never say "board".
argument-hint: "[router model or OpenWrt profile]"
---

# FerriteWRT board forge

Request: $ARGUMENTS

The procedure is in `.agents/skills/ferrite-forge/SKILL.md`, at the repository root, where
every coding agent finds the same one. Read that file in full now, then carry out its steps
for the request above. This file holds none of the steps.
