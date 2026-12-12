-- Standalone Lite XL user profile. No transport, background refresh or session restore.
local config = require "core.config"
local style = require "core.style"

local cjk_font_path = DATADIR .. "/fonts/NotoSansCJKsc-Regular.otf"
local function cjk_font(size)
  return renderer.font.load(cjk_font_path, size, {
    antialiasing = "grayscale",
    hinting = "slight",
  })
end

-- Keep Lite XL's native Latin faces first and use the bundled Noto font only
-- for glyphs they do not contain. This preserves monospace code rendering
-- while making every Chinese UI/editor label deterministic and portable.
style.font = renderer.font.group({ style.font, cjk_font(15 * SCALE) })
style.code_font = renderer.font.group({ style.code_font, cjk_font(15 * SCALE) })
style.big_font = renderer.font.group({ style.big_font, cjk_font(46 * SCALE) })

config.plugins.treeview = { size = 244 * SCALE }
config.plugins.recore = false
config.plugins.lsp = false
config.plugins.workspace = false
config.plugins.toolbarview = false
config.plugins.plugin_manager = false
config.plugins.autoreload = { always_show_nagview = true }
config.plugins.scale = { mode = "system" }
config.max_tabs = 12
-- The large-project iterator matches bare basenames, unlike dirwatch's
-- directory-only patterns. Exact reserved names work in both paths.
for _, name in ipairs({ ".history", ".journal", ".cas", ".runs", ".recore",
                        ".forge-local", ".git", "node_modules", ".cache" }) do
  table.insert(config.ignore_files, "^" .. name:gsub("([^%w_])", "%%%1") .. "$")
end
return {}
