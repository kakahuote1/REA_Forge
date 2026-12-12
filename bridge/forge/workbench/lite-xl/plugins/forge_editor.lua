-- mod-version:3
-- priority:120
-- A small native Lite XL header: no external process or backend dependency.
local core = require "core"
local common = require "core.common"
local command = require "core.command"
local style = require "core.style"
local View = require "core.view"
local Header = View:extend()
local ui = {}

-- Former views used a byte-oriented dropdown and let a zero-width label spill.
-- Measure complete code points including the suffix, even for very narrow areas.
function ui.fit(font, text, width)
  if width <= 0 then return "" end
  text = tostring(text or ""):gsub("[%c]", " ")
  if font:get_width(text) <= width then return text end
  local suffix = "..."
  if font:get_width(suffix) > width then return "" end
  local low, high = 0, utf8.len(text)
  if not high then return suffix end
  local function prefix(n)
    return text:sub(1, (utf8.offset(text, n + 1) or (#text + 1)) - 1) .. suffix
  end
  while low < high do
    local mid = math.floor((low + high + 1) / 2)
    if font:get_width(prefix(mid)) <= width then low = mid else high = mid - 1 end
  end
  return prefix(low)
end

function ui.active_doc()
  for _, view in ipairs({core.active_view or false, core.last_active_view or false,
                         core.root_view:get_primary_node().active_view or false}) do
    if view and view.doc and view.doc.is_dirty then
      local node = core.root_view.root_node:get_node_for_view(view)
      if node and node.active_view == view then return view end
    end
  end
end

function ui.caption()
  local view = ui.active_doc()
  if not view then return "未打开文件" end
  local doc = view.doc
  local name = (doc.abs_filename or doc.filename or "未命名"):gsub("\\", "/")
  local root = (core.project_dir or ""):gsub("\\", "/"):gsub("/+$", "") .. "/"
  if #root > 1 and name:sub(1, #root) == root then name = name:sub(#root + 1) end
  return (doc:is_dirty() and "* " or "") .. name
end

function Header:new()
  View.new(self)
  self.hits = {}
  self.size.y = math.ceil(style.font:get_height() + 14 * SCALE)
end

function Header:update()
  View.update(self)
  self.size.y = math.ceil(style.font:get_height() + 14 * SCALE)
end

local controls = {
  {"文件树", "treeview:toggle"},
  {"查找文件", "core:find-file"},
  {"命令", "core:find-command"},
  {"保存", "doc:save"}
}
function Header:draw()
  self:draw_background(style.background2)
  self.hits = {}
  local pad, h = math.ceil(8 * SCALE), self.size.y
  local x, y = self.position.x + pad, self.position.y
  local right = self.position.x + self.size.x - pad
  for _, control in ipairs(controls) do
    local width = math.ceil(style.font:get_width(control[1])) + pad * 2
    if right - x < width + 90 * SCALE then break end
    local enabled = control[2] ~= "doc:save" or ui.active_doc() ~= nil
    renderer.draw_rect(x, y + 2, width, h - 4, style.background3)
    common.draw_text(style.font, enabled and style.text or style.dim, control[1],
                     "left", x + pad, y, width - pad * 2, h)
    if enabled then
      table.insert(self.hits, {start=x, stop=x+width, command=control[2]})
    end
    x = x + width + pad
  end
  if x < right then
    local text = ui.fit(style.font, ui.caption(), right - x)
    common.draw_text(style.font, style.text, text, "left", x, y, right-x, h)
  end
end

function Header:on_mouse_pressed(button, x, y)
  if button ~= "left" or y < self.position.y or y >= self.position.y+self.size.y then return false end
  for _, hit in ipairs(self.hits) do
    if hit.start <= x and x < hit.stop and hit.stop <= self.position.x+self.size.x then
      local view = ui.active_doc()
      if hit.command == "doc:save" and not view then return true end
      if view then core.set_active_view(view) end
      command.perform(hit.command)
      return true
    end
  end
  return false
end

core.root_view:get_primary_node():split("up", Header(), {y=true}, false)
core.root_view.root_node:update_layout()
return ui
