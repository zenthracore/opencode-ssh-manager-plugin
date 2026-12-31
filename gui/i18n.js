"use strict"

// Localization for the window half.
//
// OpenCode's I18n service reads `locales/<locale-id>.json` next to `plugin.toml`, uses the
// interface language selected in the app, falls back to `locales/en.json`, and redraws every
// view on its own when the language changes. We expose `T` and also bump our own signal on
// `I18n.Changed` so state held in `env` (dialog titles, cached notes) is rebuilt as well.

function createI18n(ctx, onChange) {
  const I18n = ctx.GetService("I18n")
  const T = (key, params) => I18n.T(key, params)

  if (I18n.Changed && typeof I18n.Changed.Connect === "function") {
    I18n.Changed.Connect(() => {
      if (typeof onChange === "function") onChange()
    })
  }

  return { T }
}

module.exports = { createI18n }
