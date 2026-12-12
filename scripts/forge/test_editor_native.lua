-- Test the user-supplied Lite XL release's actual Lua widgets with a fake window.
-- Deliberately never import the application bootstrap or user project modules.
local data = assert(arg[1], "supply the trusted Lite XL data directory")
local profile = "bridge/forge/workbench/lite-xl/"
local function noop() end
local function forbidden() error("unexpected external operation") end
os.execute, io.popen, os.remove, os.rename = forbidden, forbidden, forbidden, forbidden
package.path, package.cpath = "", ""
for _, name in ipairs{"core.object","core.view","core.command","core.node",
  "core.rootview","core.contextmenu","core.logview","plugins.treeview"} do
  local path = data.."/"..name:gsub("%.","/")..".lua"
  package.preload[name] = assert(loadfile(path,"t"))
end
SCALE, DATADIR, PATHSEP = 1, data, "/"
local font = {get_height=function() return 16 end,get_width=function(_,s) return utf8.len(s)*12 end}
local style = {padding={x=6,y=4},divider_size=1,drag_overlay={0,0,0,0},drag_overlay_tab={0,0,0,0},
  tab_width=120,font=font,icon_font=font,code_font=font,big_font=font}
local common = {clamp=function(x,a,b) return math.max(a,math.min(b,x)) end,
  round=function(x) return math.floor(x+.5) end,
  basename=function(s) return s:match("[^/]+$") end,
  merge=function(t,src) for k,v in pairs(src) do t[k]=v end;return t end}
local core={project_dir="/test", log_items={}, status_view={show_message=noop},request_cursor=noop,
  try=function(f,...) return true,f(...) end, log_quiet=noop}
package.loaded.core=core
package.loaded["core.common"]=common
package.loaded["core.style"]=style
package.loaded["core.config"]={plugins={},ignore_files={},transitions=false}
package.loaded["core.keymap"]={add=noop,get_binding=noop}
package.loaded["core.scrollbar"]=function() return {
  on_mouse_left=noop,overlaps=noop,set_size=noop,set_percent=noop,update=noop} end
renderer={draw_rect=noop,font={load=noop,group=function(t) return t[1] end}}
system={get_time=function() return 1 end,path_compare=function(a,_,b) return a<b end}
local View=require "core.view"
for _,k in ipairs{"emptyview","docview","commandview"} do package.loaded["core."..k]=View:extend() end
function core.set_active_view(view)
  if view~=core.active_view then core.last_active_view,core.active_view=core.active_view,view end
end
local project={name="/test",item={filename="/test",topdir=true,type="dir"},
  files={{filename="apps",type="dir"},{filename="projects",type="dir"},
    {filename="projects/foo.ts",type="file"},{filename="projects-old",type="dir"},
    {filename="templates",type="dir"}}}
core.project_directories={project}
function core.project_dir_by_name(name) if project.name==name then return project end end
local root=require("core.rootview")()
core.root_view=root
local node=root.root_node
node.is_primary_node=true
root.size.x,root.size.y=1100,700
node.size.x,node.size.y=root.size.x,root.size.y
local command=require "core.command"
local labels, region={},nil
function common.draw_text(_,_,text,_,x,y,w,h)
  labels[region..text]={x=x+w/2,y=y+h/2}
end
dofile(profile.."init.lua")
local tree = require "plugins.treeview"
local ui = dofile(profile.."plugins/forge_editor.lua")
local panel=node.a.a.active_view
local header=node.b.a.active_view
local function render()
  labels={}
  root:update()
  region="sidebar:"
  panel:draw()
  region="header:"
  header:draw()
end
local function click(name)
  local hit=assert(labels[name],name)
  assert(root:on_mouse_pressed("left",hit.x,hit.y,1))
end
render()
assert(panel.position.x==tree.position.x and panel.position.y+panel.size.y<tree.position.y)
node.a:resize("x",250)
render()
assert(tree.target_size==250 and panel.size.x==250)
click("sidebar:脚本库 v")
local menu=tree.contextmenu
assert(menu.show_context_menu and #menu.items==3)
menu:update()
assert(menu.items[1].text=="项目")
local x,y=menu.position.x+8,menu.position.y+9
assert(menu:on_mouse_moved(x,y))
assert(root:on_mouse_pressed("left",x,y,1))
assert(tree.selected_item.filename=="projects" and tree.selected_item.expanded)
local function rows()
  local names={}
  for item in tree:each_item() do table.insert(names,item.filename) end
  return table.concat(names,",")
end
assert(rows()=="projects,projects/foo.ts")
assert(command.perform("treeview:next") and tree.selected_item.filename=="projects/foo.ts")
render()
assert(labels["header:侧栏"].x>tree.size.x and labels["sidebar:文件树"].x<tree.size.x)
click("sidebar:文件树")
assert(rows():find("projects-old",1,true))
assert(command.perform("forge-library:apps"))
assert(rows()=="apps")
assert(command.perform("forge-library:all"))
click("header:侧栏")
render()
assert(tree.size.x==0 and panel.size.y==0)
click("header:侧栏")
render()
assert(panel.size.y>0)
print("PASS: native tree, menu dispatch, keyboard selection, scope, collapse and reopen")
local function bottom()
  return node.b.b.b.active_view
end
local log=bottom()
assert(log.size.y==0 and log.context=="application")
local primary=root:get_primary_node()
local before=primary.size.y
click("header:输出")
render()
assert(log.size.y>0 and primary.size.y+log.size.y+style.divider_size==before)
assert(node.b.b.b:resize("y",168))
render()
assert(log.size.y==168)
core.log_items[1]={text="test"}
render()
assert(log.last_item==core.log_items[1])
root:close_all_docviews()
render()
assert(bottom()==log and log.size.y>0)
assert(command.perform("forge-editor:toggle-output"))
render()
assert(log.size.y==0 and root:get_primary_node().size.y==before)
print("PASS: native log dock, layout, project reset and command toggle")
