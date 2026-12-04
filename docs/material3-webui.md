# Material 3 WebUI

Flygisk uses baseline Material 3 geometry and a paired teal color scheme. The system light or dark preference selects the scheme. Roboto comes from Android's system fonts. All icons are inline SVGs from Google's Material Design Icons, with attribution in `module/webroot/NOTICE`. The WebUI needs no network access or build step.

| Component | Implementation |
| --- | --- |
| Small app bar | 64px high, title large at 22/28px, 48px refresh target. |
| Navigation bar | 80px high, 64×32px secondary-container active indicator, 24px outlined and filled icons, label medium at 12/16px. |
| Buttons | 40px visible filled or outlined container inside a 48px touch target, full shape, label large at 14/20px. |
| Switches | 52×32px track with a 2px outline, 16px unselected handle, 24px selected handle, 28px pressed handle, 52×48px touch target. |
| Outlined fields | 56px height, 4px shape, 1px outline and 2px focus outline, body large at 16/24px, persistent labels. Native selects retain platform keyboard and accessibility behavior. |
| Lists | 16px horizontal padding, 72px minimum for headline and supporting text. Rows expand for descriptions, module badges and long package names. |
| Type and spacing | Headline small at 28/36px, title medium at 16/24px, body medium at 14/20px, body small at 12/16px. Layout uses a 4px spacing scale and 16px page margins. |

Text and backgrounds use semantic `--md-sys-color-*` pairs. Status labels include text. Container colors separate sections without shadows. Focus and pressed state layers use 12% opacity, with a visible keyboard focus outline. Navigation and content account for system safe areas. Reduced motion disables switch transitions. Initial skeletons match the data layout, announce loading through `aria-busy`, and clear when loading fails.

Switches expose `role="switch"`, `aria-checked` and a stable accessible name. Config descriptions link through `aria-describedby`. Navigation tabs link to their panels and support arrow, Home and End keys. Search and filter fields have persistent labels.

Runtime reports the daemon's NoMount installation, enablement, availability, active state, version and error. Missing NoMount data displays "Not reported". Mounts explains that NoMount uses VFS rules, so an empty bind-mount list cannot establish its active state. Existing commands, shell quoting, callback bridge, app-policy values and filtering stay intact.

Primary references:

- [Material 3 color roles](https://m3.material.io/styles/color/roles) and [Material Web color tokens](https://github.com/material-components/material-web/blob/main/tokens/versions/v0_192/_md-sys-color.scss).
- [Material Web typography tokens](https://github.com/material-components/material-web/blob/main/tokens/versions/v0_192/_md-sys-typescale.scss).
- [Navigation bar tokens](https://github.com/material-components/material-web/blob/main/tokens/versions/v0_192/_md-comp-navigation-bar.scss), [small app bar tokens](https://github.com/material-components/material-web/blob/main/tokens/versions/v0_192/_md-comp-top-app-bar-small.scss) and [switch tokens](https://github.com/material-components/material-web/blob/main/tokens/versions/v0_192/_md-comp-switch.scss).
- [Filled button tokens](https://github.com/material-components/material-web/blob/main/tokens/versions/v0_192/_md-comp-filled-button.scss), [outlined text field tokens](https://github.com/material-components/material-web/blob/main/tokens/versions/v0_192/_md-comp-outlined-text-field.scss), [list tokens](https://github.com/material-components/material-web/blob/main/tokens/versions/v0_192/_md-comp-list.scss) and [state layer tokens](https://github.com/material-components/material-web/blob/main/tokens/versions/v0_192/_md-sys-state.scss).

Validation covers JavaScript syntax, static DOM and ARIA references, local assets, preserved bridge and queue hooks, and text contrast in both schemes. Manual checks inside KernelSU on the Redmi covered both themes, navigation, switches, search, native select dialogs, and log/config reload. The runtime overview and switches passed the device's screen accessibility audit. Full TalkBack navigation remains unchecked. See [the Redmi validation report](redmi-validation-2026-12-04.md) for the scope and limits. No coded UI tests were added.
