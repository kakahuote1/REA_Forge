-- Headless checks: only the two Forge source files are loaded.
local root = "bridge/forge/workbench/lite-xl/"
local invoked, labels, bar, doc_view = {}, {}, nil, nil
local old = function() error("no external process permitted") end
os.execute, io.popen = old, old
SCALE, DATADIR = 1, "fixture"
local advances
if arg[1] == "--advances" then
  advances = {}
  for line in io.lines() do
    local code, width = line:match("^(%d+) ([%d.]+)$")
    advances[assert(tonumber(code))] = assert(tonumber(width))
  end
  assert(advances[65])
end
local function font(w)
  return {
    get_width = function(_, s)
      local result = 0
      for _, c in utf8.codes(s) do
        local width = advances and math.ceil(assert(advances[c]) * 15 * w / 7)
        result = result + (width or (c < 128 and w or 2*w))
      end
      return result
    end,
    get_height = function() return w * 2 end
  }
end
local style = { font=font(7), code_font=font(8), big_font=font(21) }
local config = { plugins = {}, ignore_files = {} }
local common = {}
local api = { project_dir = "D:\\项目", root_view = {root_node = {update_layout=function() end}} }
local node = { split = function(_,side,view)
  if side=="up" then bar=view else assert(side=="down" and view.size.y==0) end
end }
function api.root_view.root_node:get_node_for_view(view)
  if api.command_view and api.command_view == view then return {active_view=view} end
  if node.active_view == view then return node end
end
function api.root_view:get_primary_node() return node end
function api.set_active_view(v) api.active_view = v end
local base = {}
function base:extend()
  return setmetatable({super=self}, {__index=self, __call=function(cls)
    local o=setmetatable({}, {__index=cls})
    o:new()
    return o
  end})
end
function base.new(o)
  o.size={x=0,y=0}
  o.position={x=0,y=0}
end
function base.update() end
function base.draw_background() end
function common.draw_text(f,_,s,_,x,y,w,h)
  assert(x>=0 and x+w<=bar.size.x and y>=0 and y+h<=bar.size.y)
  assert(utf8.len(s) and f:get_width(s)<=w, "invalid or overflowing text")
  local previous = labels[#labels]
  if previous then assert(previous.edge<=x,"overlap") end
  table.insert(labels, {edge=x+w, text=s, x=x})
end
renderer={font={load=function() return {} end,group=function(arr) return arr[1] end},
          draw_rect=function() end}
package.loaded["core"] = api
package.loaded["core.view"] = base
package.loaded["core.doc"] = {save=old}
package.loaded["core.logview"] = base:extend()
package.loaded["core.style"] = style
package.loaded["core.common"] = common
package.loaded["core.config"] = config
package.loaded["core.command"] = {perform=function(name)
  if name=="doc:save" then assert(api.active_view==doc_view) end
  invoked[#invoked+1]=name
end}
-- Sidebar events exercise the real plugin, never a filesystem or a device.
local sidebar, bindings, menu = nil, {}, {}
local root_dir = {name=api.project_dir, files={{filename="common",type="dir"},
  {filename="projects",type="dir"},{filename="projects/abc.ts",type="file"},
  {filename="templates",type="file"}}}
function api.project_dir_by_name(name)
  if root_dir.name==name then return root_dir end
end
local tree = {visible=true, contextmenu=menu, scroll={y=0,to={y=0}}, node={type="leaf"}}
local function row(name, depth, kind)
  return {dir_name=root_dir.name,filename=name,depth=depth,type=kind}
end
local folder=row("projects",1,"dir")
local rows={row("项目",0,"dir"),folder,row("projects/abc.ts",2,"file"),row("common",1,"dir")}
function tree.node:split(direction, view, lock)
  assert(direction=="up" and lock.y)
  sidebar=view
end
function tree:each_item()
  local i=0
  return function()
    i=i+1
    if rows[i] then return rows[i],0,i*20,245,20 end
    self.count_lines=#rows
  end
end
function tree:set_selection(item) self.selected_item=item end
function tree:toggle_expand(expand) self.selected_item.expanded=expand end
local cmds=package.loaded["core.command"]
function cmds.add(pred, items)
  for name, run in pairs(items) do bindings[name]={run=run,valid=pred} end
end
function menu:register(pred, items) self.valid,self.choices=pred,items end
function menu:show(x,y)
  assert(self.valid())
  self.x,self.y=x,y
  self.show_context_menu=true
  return true
end
function menu:hide() self.show_context_menu=false end
package.loaded["plugins.treeview"]=tree

dofile(root.."init.lua")
assert(config.plugins.recore==false and config.plugins.lsp==false and config.plugins.treeview.size>0)
local ui = dofile(root.."plugins/forge_editor.lua")
local long = string.rep("中A文", 65)..".ts"
for w=0,200 do
  local fitted = ui.fit(style.font,long,w)
  assert(utf8.len(fitted) and style.font:get_width(fitted)<=w)
  local caption = ui.fit_caption(style.font,"* "..long,w)
  assert(utf8.len(caption) and style.font:get_width(caption)<=w)
  if w>=style.font:get_width("* ....ts") then
    assert(caption:sub(1,2)=="* " and caption:sub(-3)==".ts")
  end
end
local sample = "* "..string.rep("项目/",35).."测试.ts"
assert(ui.fit_caption(style.font,sample,style.font:get_width("* .../测试.ts"))=="* .../测试.ts")
local function draw(width,scale)
  labels={}
  SCALE=scale
  style.font=font(7*scale)
  bar.size.x=width
  bar:update()
  bar:draw()
end
draw(900,1)
assert(#invoked==0 and ui.active_doc()==nil)
doc_view={context="session",doc={abs_filename="D:\\项目\\测试\\"..long, is_dirty=function() return true end}}
node.active_view=doc_view
for _,s in ipairs{1,1.25,1.5,1.75,2} do
  for _,w in ipairs{0,8,30,96,240,480,680,960,1280,1920} do draw(w,s) end
end
assert(#invoked==0 and ui.active_doc()==doc_view)
api.command_view={context="application", doc={filename="command",is_dirty=function() return false end}}
api.active_view=api.command_view
assert(ui.active_doc()==doc_view)
api.active_view=bar
api.last_active_view=api.command_view
assert(ui.active_doc()==doc_view)
draw(960,1)
local other={context="session",doc={filename="other.md",is_dirty=function() return false end}}
node.active_view=other
local stale_click=false
for _,item in ipairs(labels) do
  if item.text=="保存" then
    stale_click=true
    bar:on_mouse_pressed("left",item.x+2,bar.size.y/2)
  end
end
assert(stale_click and #invoked==0)
node.active_view=doc_view
local function click_save()
  for _,item in ipairs(labels) do
    if item.text=="保存" then
      assert(bar:on_mouse_pressed("left",item.x+2,bar.size.y/2))
      assert(#invoked==0)
      return
    end
  end
  error("missing save button")
end
local abs = doc_view.doc.abs_filename
doc_view.doc.abs_filename,doc_view.doc.filename=nil,"a.ts"
draw(960,1)
doc_view.doc.filename="b.ts"
click_save()
draw(960,1)
local project = api.project_dir
api.project_dir="D:\\other"
click_save()
api.project_dir=project
draw(960,1)
local focus = api.set_active_view
api.set_active_view=function(view) focus(view); view.doc.filename="renamed.ts" end
click_save()
api.set_active_view=focus
doc_view.doc.abs_filename,doc_view.doc.filename=abs,nil
print("PASS: clipped filename and extension, dirty flag, relative rename, project switch and focus race")
assert(ui.caption():find("测试",1,true) and ui.caption():find("*",1,true))
doc_view.doc.abs_filename="D:\\项目二\\abc.ts"
assert(ui.caption():find("项目二",1,true))
draw(960,1)
for _,item in ipairs(labels) do
  if item.text=="保存" then
    api.active_view=bar
    bar:on_mouse_pressed("left", item.x+2, bar.size.y/2)
  end
end
assert(#invoked==1 and invoked[1]=="doc:save")
node.active_view=nil
draw(960,1)
for _,item in ipairs(labels) do
  if item.text=="保存" then bar:on_mouse_pressed("left",item.x+2,bar.size.y/2) end
end
assert(#invoked==1)
print("PASS: 50 viewports, 201 UTF-8 widths, inert profile, explicit save, active document")

-- Model a renderer receiving two independent, non-persistent status observations.
local selection = { id="two", generation="boot-a", revision=7 }
local intent = { configured=true, requested=true }
local function current()
  return { id="two", generation="boot-a", revision=7, observed_at=10, ready=true }
end
local function display(saved, fact, now, scope)
  return ui.status(scope or selection, saved, fact, now or 11)
end
assert(display({}, nil)=="未核实")
assert(display({configured=false}, nil)=="未配置")
assert(display({configured=true}, nil)=="已配置")
assert(display(intent, nil)=="已请求")
assert(display(intent, current())=="当前就绪")
assert(display(intent, current(), 9)=="已请求")
assert(display(intent, current(), 60)=="已请求")
assert(display(intent, current(), 11, {})=="已请求")
assert(display({recovering=true}, current())=="恢复待处理")
for key, value in pairs({id="three", generation="boot-b", revision=8}) do
  local changed=current()
  changed[key]=value
  assert(display(intent, changed)=="已请求")
end
local stopped, waiting = current(), current()
stopped.stopped=true
waiting.waiting=true
assert(display(intent, stopped)=="已停止")
assert(display(intent, waiting)=="等待 Fiddler")
local frame = {selection=selection, frida={intent=intent, observed=current()},
  fiddler={intent=intent, observed=waiting}}
local info = ui.summary(frame,11)
assert(info:find("Frida 当前就绪",1,true) and info:find("Fiddler 等待 Fiddler",1,true)==nil)
assert(info:find("等待 Fiddler",1,true) and info:find("本机 未核实",1,true))
assert(ui.summary(nil,11)=="离线编辑")
assert(ui.summary(frame,60):find("当前就绪",1,true)==nil)
local failed = current()
failed.failed = true
assert(display(intent, failed)=="已请求")
frame.host = current()
frame.host.enabled = false
assert(ui.summary(frame,11):find("本机 关",1,true))
assert(ui.summary(frame,60):find("本机 未核实",1,true))
system = {get_time=function() return 11 end,
          path_compare=function(a,_,b) return a<b end}
ui.set_display(frame)
for _,w in ipairs{30,160,300,650,960,1920} do draw(w,1.5) end
ui.set_display(nil)
assert(#invoked==1)
print("PASS: read-only status, prior boot, wrong instance, failed refresh, stale request and independent sources")
if advances then print("PASS: measured font advances, command field excluded, stale save refused") end

assert(sidebar, "missing selector in the native file tree")
local function draw_selector(width, scale)
  local saved=bar
  bar=sidebar
  draw(width,scale)
  bar=saved
end
local function choose(command)
  assert(bindings[command].valid())
  menu:hide()
  bindings[command].run()
end
for _,scale in ipairs{1,1.25,1.5,1.75,2} do
  for _,width in ipairs{0,1,32,100,140,244,440} do draw_selector(width,scale) end
end
draw_selector(244,1)
assert(#labels==2 and labels[1].text=="文件树")
api.active_view=sidebar
assert(sidebar:on_mouse_pressed("left",labels[2].x+1,4))
assert(menu.show_context_menu and menu.y==sidebar.size.y)
assert(not bindings["forge-library:templates"].valid())
choose("forge-library:projects")
assert(folder.expanded and tree.selected_item==folder)
local function names()
  local result={}
  for item in tree:each_item() do table.insert(result,item.filename) end
  return table.concat(result,";")
end
assert(names()=="projects;projects/abc.ts" and tree.count_lines==2)
draw_selector(244,1)
assert(labels[2].text:find("项目",1,true))
assert(sidebar:on_mouse_pressed("left",labels[1].x+1,4))
assert(names():find("common",1,true) and tree.count_lines==4)
assert(api.active_view==tree)
api.active_view=sidebar
draw_selector(244,1)
assert(sidebar:on_mouse_pressed("left",labels[2].x+1,4))
local old=root_dir
root_dir={name=old.name,files=old.files}
assert(not bindings["forge-library:projects"].valid())
draw_selector(244,1)
assert(not menu.show_context_menu)
assert(names():find("common",1,true))
root_dir.files={}
draw_selector(244,1)
assert(labels[2].text=="暂无脚本库" and not bindings["forge-library:projects"].valid())
tree.visible=false
draw_selector(244,1)
assert(#labels==0 and sidebar.size.y==0)
tree.visible=true
root_dir.files={}
for i=1,8192 do root_dir.files[i]={type="dir",filename=string.format("a%05d",i)} end
table.insert(root_dir.files,{type="dir",filename="projects"})
local comparisons=0
system.path_compare=function(a,_,b)
  comparisons=comparisons+1
  return a<b
end
draw_selector(244,1)
assert(comparisons>0 and comparisons<20)
choose("forge-library:projects")
assert(names()=="projects;projects/abc.ts")
bindings["forge-library:all"].run()
assert(names():find("common",1,true))
assert(#invoked==1)
print("PASS: sidebar, 35 widths/scales, reset, project change, empty, hidden, 8193 entries: "..comparisons.." comparisons")
