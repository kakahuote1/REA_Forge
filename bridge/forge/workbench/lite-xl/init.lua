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

-- Lite XL 2.1.8 does not inspect write/close results in Doc:save. Install
-- once, before plugins wrap that method. Keep the native writer, encoding,
-- whitespace handling and Save As UI; verify only an explicit save.
local Doc = require "core.doc"
if not Doc.forge_readback then
  local save = Doc.save
  local function verify(doc, name)
    local fp = assert(io.open(name, "rb"))
    local ok, err = pcall(function()
      for _, line in ipairs(doc.lines) do
        if doc.crlf then line = line:gsub("\n", "\r\n") end
        for start = 1, #line, 65536 do
          local block = line:sub(start, start + 65535)
          assert(fp:read(#block) == block, "Saved bytes differ from the editor buffer")
        end
      end
      local extra, failure = fp:read(1)
      assert(extra == nil and not failure, "Unable to confirm the end of the saved file")
    end)
    local closed, why = fp:close()
    assert(ok, err)
    assert(closed, why or "Unable to close saved file after verification")
  end

  function Doc:save(filename, absolute)
    local prior, path, fresh = self.filename, self.abs_filename, self.new_file
    local ok, err = pcall(function()
      save(self, filename, absolute)
      verify(self, filename or prior)
    end)
    if not ok then
      self.clean_change_id = -1
      self.new_file = fresh
      if self.filename ~= prior or self.abs_filename ~= path then
        self:set_filename(prior, path)
      end
      error(err, 0)
    end
  end
  Doc.forge_readback = true
end

-- The large-project iterator matches bare basenames, unlike dirwatch's
-- directory-only patterns. Exact reserved names work in both paths.
for _, name in ipairs({ ".history", ".journal", ".cas", ".runs", ".recore",
                        ".forge-local", ".git", "node_modules", ".cache" }) do
  table.insert(config.ignore_files, "^" .. name:gsub("([^%w_])", "%%%1") .. "$")
end
return {}
