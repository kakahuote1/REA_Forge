-- priority:120
-- mod-version:3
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
    if view and view.context == "session" and view.doc and view.doc.is_dirty then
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

-- Keep the filename (especially its extension) and dirty mark visible first.
function ui.fit_caption(font, text, width)
  text = text:gsub("[%c]", " ")
  if font:get_width(text) <= width then return text end
  local mark = text:sub(1, 2) == "* " and "* " or ""
  local stem = text:sub(#mark + 1)
  local prefix = mark .. "..."
  if font:get_width(prefix) > width then
    return mark ~= "" and font:get_width("*") <= width and "*" or ""
  end
  local low, high = 0, utf8.len(stem)
  if not high then return prefix end
  local function tail(n)
    if n == 0 then return prefix end
    return prefix .. stem:sub(utf8.offset(stem, -n))
  end
  while low < high do
    local mid = math.floor((low + high + 1) / 2)
    if font:get_width(tail(mid)) <= width then low = mid else high = mid - 1 end
  end
  return tail(low)
end

-- Pure presentation only: persisted preferences never attest to a live service.
-- The producer supplies a per-selection/reopen generation and monotonically
-- increasing refresh revision. Observations use system.get_time(), not wall time.
local display
local function fresh(scope, fact, now)
  if type(scope) ~= "table" or type(fact) ~= "table" or type(now) ~= "number"
    or type(fact.observed_at) ~= "number" then return false end
  local age = now - fact.observed_at
  return type(scope.id)=="string" and scope.id~="" and scope.id==fact.id
     and type(scope.generation)=="string" and scope.generation~=""
     and scope.generation==fact.generation and type(scope.revision)=="number"
     and scope.revision==fact.revision and age>=0 and age<=5 and fact.failed~=true
end

function ui.status(scope, intent, fact, now)
  intent = type(intent)=="table" and intent or {}
  if intent.recovering==true then return "恢复待处理" end
  if fresh(scope, fact, now) then
    if fact.recovering==true then return "恢复待处理" end
    if fact.stopped==true then return "已停止" end
    if fact.waiting==true then return "等待 Fiddler" end
    if fact.ready==true then return "当前就绪" end
  end
  if intent.requested==true then return "已请求" end
  if intent.configured==true then return "已配置" end
  if intent.configured==false then return "未配置" end
  return "未核实"
end

function ui.summary(frame, now)
  if type(frame)~="table" then return "离线编辑" end
  local function state(key)
    local data = frame[key]
    if type(data)~="table" then return "未核实" end
    return ui.status(frame.selection, data.intent, data.observed, now)
  end
  local capture = state("fiddler")
  if capture~="等待 Fiddler" then capture="Fiddler "..capture end
  local host = "未核实"
  if fresh(frame.selection, frame.host, now) then
    if frame.host.enabled==true then host="开"
    elseif frame.host.enabled==false then host="关" end
  end
  return "Frida "..state("frida").."   "..capture.."   本机 "..host
end

-- This hook neither requests observations nor changes the selected environment.
function ui.set_display(frame)
  display = frame
  core.redraw = true
end

function Header:new()
  View.new(self)
  self.hits = {}
  self.size.y = math.ceil(style.font:get_height() + 14 * SCALE)
end

function Header:update()
  View.update(self)
  self.size.y = math.ceil(style.font:get_height() + 14 * SCALE)
  local summary = ui.summary(display, display and system.get_time())
  if summary ~= self.summary then
    self.summary = summary
    core.redraw = true
  end
end

local controls = {
  {"侧栏", "treeview:toggle"},
  {"查找文件", "core:find-file"},
  {"命令", "core:find-command"},
  {"保存", "doc:save"},
  {"输出", "forge-editor:toggle-output"}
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
    local saving = control[2] == "doc:save"
    local view = saving and ui.active_doc()
    local enabled = not saving or view ~= nil
    renderer.draw_rect(x, y + 2, width, h - 4, style.background3)
    common.draw_text(style.font, enabled and style.text or style.dim, control[1],
                     "left", x + pad, y, width - pad * 2, h)
    if enabled then
      table.insert(self.hits, {start=x, stop=x+width, command=control[2],
                               doc=view and view.doc, filename=view and view.doc.filename,
                               absolute=view and view.doc.abs_filename, root=core.project_dir})
    end
    x = x + width + pad
  end
  if x < right then
    local summary = self.summary or "离线编辑"
    local width = math.ceil(style.font:get_width(summary))
    local room = right - x
    local show = room >= width + pad + 120 * SCALE
    local title_width = show and room-width-pad or room
    local text = ui.fit_caption(style.font, ui.caption(), title_width)
    common.draw_text(style.font, style.text, text, "left", x, y, title_width, h)
    if show then
      common.draw_text(style.font, style.dim, summary, "left", right-width, y, width, h)
    end
  end
end

local function same_target(view, hit)
  return view and view.doc == hit.doc and view.doc.abs_filename == hit.absolute
    and view.doc.filename == hit.filename and core.project_dir == hit.root
end

function Header:on_mouse_pressed(button, x, y)
  if button ~= "left" or y < self.position.y or y >= self.position.y+self.size.y then return false end
  for _, hit in ipairs(self.hits) do
    if hit.start <= x and x < hit.stop and hit.stop <= self.position.x+self.size.x then
      local view = ui.active_doc()
      if hit.command == "doc:save" and not same_target(view, hit) then
        core.redraw = true
        return true
      end
      if view then core.set_active_view(view) end
      if hit.command == "doc:save" and (core.active_view ~= view or not same_target(view, hit)) then
        core.redraw = true
        return true
      end
      command.perform(hit.command)
      return true
    end
  end
  return false
end

-- Keep Lite XL's file objects, keyboard navigation and open/save commands.
-- The selector scopes only the tree iterator; no project or directory changes.
local Library = View:extend()
local sections = {
  {"projects","项目"}, {"common","公共"}, {"apps","应用"},
  {"templates","模板"}, {"community","社区"}, {"generated","生成"}
}

local function current_project()
  return core.project_dir_by_name(core.project_dir)
end

local function find_folder(project, name)
  -- Use the same ordering as Lite XL's project index. No disk reads or
  -- linear scans of a large, unchanged project on idle frames.
  local files = project and project.files
  if not files then return end
  local lo, hi = 1, #files
  while lo<=hi do
    local mid = (lo+hi)//2
    local item = files[mid]
    if item.filename==name and item.type=="dir" then return item end
    if system.path_compare(name,"dir",item.filename,item.type) then
      hi=mid-1
    else
      lo=mid+1
    end
  end
end

function Library:new()
  View.new(self)
  self.size.y = math.ceil(style.font:get_height()+14*SCALE)
  self.hits = {}
end

function Library:reset()
  local tree = self.tree
  self.scope = nil
  tree.hovered_item = nil
  tree:set_selection(nil)
  tree.scroll.y, tree.scroll.to.y = 0, 0
  core.redraw = true
end

function Library:pick(section)
  local project = current_project()
  if not project or project ~= self.project or (self.open_for and self.open_for ~= project) then return end
  local tree = self.tree
  if section and not find_folder(project, section[1]) then return end
  self:reset()
  tree.visible = true
  core.set_active_view(tree)
  if not section then return end
  -- Reveal the root first, even if the project was previously collapsed.
  for item in tree:each_item() do
    if item.dir_name==project.name and item.depth==0 then
      if not item.expanded then
        tree:set_selection(item)
        tree:toggle_expand(true)
      end
      break
    end
  end
  for item in tree:each_item() do
    if item.dir_name==project.name and item.filename==section[1] and item.type=="dir" then
      tree:set_selection(item)
      if not item.expanded then tree:toggle_expand(true) end
      self.scope = section
      return
    end
  end
end

function Library:attach(tree)
  self.tree = tree
  local menu, each_item = tree.contextmenu, tree.each_item
  local choices = {}
  for _, section in ipairs(sections) do
    local key = "forge-library:" .. section[1]
    local function valid()
      return self.project and self.project == current_project()
        and find_folder(self.project, section[1]) ~= nil
    end
    command.add(valid, {[key]=function() self:pick(section) end})
    table.insert(choices, {text=section[2], command=key})
  end
  command.add(nil, {["forge-library:all"]=function() self:pick(nil) end})
  menu:register(function() return core.active_view==self and self.open_for~=nil end, choices)
  tree.node:split("up", self, {y=true})

  function tree.each_item(view)
    local scope = self.scope
    if not scope or current_project() ~= self.project then return each_item(view) end
    local name = scope[1]
    return coroutine.wrap(function()
      local count, first = 0, nil
      for item, x,y,w,h in each_item(view) do
        first = first or y
        if item.dir_name==self.project.name and item.depth==1 then
          if count>0 then break end
        end
        if item.dir_name==self.project.name and item.depth>0 and
           (item.filename==name or (count>0 and item.depth>1)) then
          coroutine.yield(item,x,first+count*h,w,h)
          count = count+1
        end
      end
      view.count_lines = count
    end)
  end
end

function Library:update()
  View.update(self)
  local menu, project = self.tree.contextmenu, current_project()
  if self.open_for and (project~=self.open_for or not self.tree.visible) then
    if menu.show_context_menu then menu:hide() end
  end
  if not menu.show_context_menu then self.open_for = nil end
  if self.project~=project or (self.scope and not find_folder(project,self.scope[1])) then
    if self.project then self:reset() end
    self.project = project
  end
  self.size.y = self.tree.visible and math.ceil(style.font:get_height()+14*SCALE) or 0
end

function Library:draw()
  self.hits = {}
  if self.size.y<=0 or self.size.x<=0 then return end
  self:draw_background(style.background2)
  local enabled = false
  for _, section in ipairs(sections) do
    if find_folder(self.project, section[1]) then enabled=true; break end
  end
  local pad, h = math.ceil(6*SCALE), self.size.y
  local x,y = self.position.x,self.position.y
  local label = self.scope and self.scope[2] or "脚本库"
  local labels = {"文件树",enabled and label.." v" or "暂无脚本库"}
  local left = math.min(math.ceil(style.font:get_width(labels[1]))+pad*2,math.floor(self.size.x*0.44))
  for index, text in ipairs(labels) do
    local w = index==1 and left or self.size.x-left
    local active = (index==1) == (not self.scope)
    if w>pad*2 then
      if active then
        renderer.draw_rect(x,y,w,h,style.background3)
        renderer.draw_rect(x,y+h-2,w,2,style.caret)
      end
      local clickable = index==1 or enabled
      common.draw_text(style.font, clickable and style.text or style.dim,
        ui.fit(style.font,text,w-pad*2),"left",x+pad,y,w-pad*2,h)
      if clickable then self.hits[index] = {left=x,right=x+w,project=self.project} end
    end
    x=x+w
  end
end

function Library:on_mouse_pressed(button,x,y)
  if button~="left" or not self.tree.visible or y<self.position.y
    or y>=self.position.y+self.size.y then return false end
  for index, hit in pairs(self.hits) do
    if x>=hit.left and x<hit.right and hit.right<=self.position.x+self.size.x then
      if not hit.project or hit.project~=current_project() then return true end
      if index==1 then
        self:pick(nil)
      elseif core.active_view==self then
        self.open_for=hit.project
        if not self.tree.contextmenu:show(hit.left, self.position.y+self.size.y) then
          self.open_for=nil
        end
      end
      return true
    end
  end
  return false
end

local tree = package.loaded["plugins.treeview"]
if type(tree)=="table" and tree.node and tree.node.type=="leaf" and tree.contextmenu then
  local selector = Library()
  selector:attach(tree)
end

core.root_view:get_primary_node():split("up", Header(), {y=true}, false)
-- Dock the native log without spawning a console or a separate message reader.
local Output = require("core.logview"):extend()
Output.context = "application"
function Output:new()
  -- The native constructor posts a clipboard hint; defer it until requested.
  View.new(self)
  self.visible=false
end

function Output:toggle()
  if not self.expanding then Output.super.new(self) end
  self.visible=not self.visible
  if not self.visible and core.active_view==self then
    core.set_active_view(ui.active_doc() or core.root_view:get_primary_node().active_view)
  end
  core.redraw=true
end

function Output:set_target_size(axis,value)
  if axis~="y" then return false end
  self.height=value
  return true
end

function Output:update()
  if not self.visible then self.size.y=0; return end
  local height=core.root_view.size.y
  local room=math.floor(height*0.38)
  self.size.y=math.min(room, math.max(3*style.font:get_height(), self.height or 140*SCALE))
  Output.super.update(self)
end

function Output:draw()
  if self.visible then Output.super.draw(self) end
end

local output = Output()
command.add(nil, {["forge-editor:toggle-output"]=function() output:toggle() end})
core.root_view:get_primary_node():split("down", output, {y=true}, true)
core.root_view.root_node:update_layout()
return ui
