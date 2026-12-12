-- Test the user-supplied Lite XL release's actual Lua widgets with a fake window.
-- Deliberately never import the application bootstrap or user project modules.
local data = assert(arg[1], "supply the trusted Lite XL data directory")
local profile = arg[2] and (arg[2].."/") or "bridge/forge/workbench/lite-xl/"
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
package.loaded["core.doc"]={save=forbidden}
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

-- Compare native dirwatch with the basename predicate used by the
-- files_limit iterator. No real directory or OS watch is opened.
local native = assert(loadfile(data.."/core/common.lua","t"))()
package.loaded["core.common"] = native
local watcher = assert(loadfile(data.."/core/dirwatch.lua","t"))()
local config = package.loaded["core.config"]
config.file_size_limit = 10
local excluded={".history",".journal",".cas",".runs",".recore",".forge-local",".git","node_modules",".cache"}
local visible={"projects","项目",".history-old",".runs2",".forge-local-copy","node_modules_backup",".gitignore"}
for _,sep in ipairs{"/","\\"} do
  PATHSEP = sep
  local entries, allowed = {}, {}
  for _,name in ipairs(excluded) do
    entries[#entries+1]=name
    assert(native.match_pattern(native.basename("dir"..sep..name),config.ignore_files),name)
  end
  for _,name in ipairs(visible) do
    entries[#entries+1]=name
    allowed[name]=true
    assert(not native.match_pattern(native.basename("dir"..sep..name),config.ignore_files),name)
  end
  system.list_dir=function(path)
    if path=="test"..sep then return entries end
    assert(allowed[native.basename(path)],"walked a reserved location")
    return {}
  end
  system.get_file_info=function() return {size=0,type="dir"} end
  local files,complete=watcher.get_directory_files({},"test","",0,function() return true end)
  assert(complete and #files==#visible)
  for _,entry in ipairs(files) do assert(allowed[entry.filename]) end
end
print("PASS: native dirwatch and large-project basename rule; 9 reserved, 7 visible, two separators")

-- Only the native bootstrap's path-selection logic. No application startup,
-- native module lookup, filesystem access, or real environment reads.
local function placement(dir, adjacent)
  local env = {
    PLATFORM="Windows", ARCH="x86_64", EXEFILE=dir.."\\lite-xl.exe",
    os={getenv=function(key) if key=="LITE_USERDIR" then return "X:\\isolated" end end},
    package={config="\\",searchers={noop,noop}}, table={pack=table.pack,unpack=table.unpack},
    system={get_file_info=function(path)
      assert(path==dir.."\\user")
      if adjacent then return {type="dir"} end
    end}, tonumber=tonumber, bit32={}, require=function(name)
      assert(name=="core.utf8string" or name=="core.process")
    end,
  }
  assert(loadfile(data.."/core/start.lua","t",env))()
  assert(env.USERDIR==(adjacent and dir.."\\user" or "X:\\isolated"))
  assert(env.package.path:sub(1,#env.USERDIR+1)==env.USERDIR.."/")
  return env.DATADIR
end
assert(placement("X:\\portable",false)=="X:\\portable\\data")
assert(placement("X:\\portable",true)=="X:\\portable\\data")
assert(placement("X:\\portable\\bin",false)=="X:\\portable\\share\\lite-xl")
print("PASS: Lite XL profile precedence and three Windows data layouts")

-- Use an in-memory input/output stream and the native Doc:load/save methods.
-- These cases describe upstream normalization, not byte-preserving recovery.
local function roundtrip(input, fault)
  local saved, checks, writes = {}, 0, 0
  local function open(name, mode)
    if mode=="rb" and writes>0 then
      checks=checks+1
      assert(name==(fault and "copy.txt" or "example.txt"))
      if fault=="open" then return nil, "read unavailable" end
      local body = table.concat(saved)
      if fault=="extra" then body=body.."!" end
      if fault=="mismatch" then body="!"..body:sub(2) end
      local pos=1
      return {close=function() return fault~="close" end, read=function(_,n)
        if fault=="read" then return nil, "cannot read" end
        if pos>#body then return nil end
        local piece=body:sub(pos,pos+n-1)
        pos=pos+#piece
        return piece
      end}
    end
    if mode=="rb" then
      assert(name=="example.txt")
      return {close=noop, lines=function()
        local cursor=1
        return function()
          if cursor>#input then return end
          local eol=input:find("\n",cursor,true) or #input+1
          local line=input:sub(cursor,eol-1)
          cursor=eol+1
          return line
        end
      end}
    end
    assert(mode=="wb")
    writes=writes+1
    if fault=="open-write" then return nil, "write unavailable" end
    return {close=noop, write=function(_,line)
      if fault=="write" then return nil,"disk full" end
      saved[#saved+1]=line
      return true
    end}
  end
  local deps = {["core.object"]=require("core.object"), ["core.doc.highlighter"]=function()
    return {lines={},soft_reset=noop} end, ["core.syntax"]={get=noop}, core=core,
    ["core.config"]=config, ["core.common"]=common}
  local env = setmetatable({io={open=open},require=function(k) return assert(deps[k],k) end},{__index=_G})
  local Doc=assert(loadfile(data.."/core/doc/init.lua","t",env))()
  Doc.reset_syntax=noop
  deps["core.doc"]=Doc
  deps["core.style"]=style
  deps["core.config"]={plugins={},ignore_files={}}
  for _=1,2 do assert(loadfile(profile.."init.lua","t",env))() end
  local doc=Doc("example.txt","X:\\example.txt",false)
  if fault then
    doc.clean_change_id=-1
    local ok = pcall(doc.save,doc,"copy.txt","X:\\copy.txt")
    assert(not ok and doc:is_dirty() and writes==1)
    assert(doc.filename=="example.txt" and doc.abs_filename=="X:\\example.txt")
    assert(checks==(fault=="open-write" and 0 or 1))
    return
  end
  doc:save()
  assert(not doc:is_dirty() and writes==1 and checks==1)
  return table.concat(saved)
end
for _,fault in ipairs{"open-write","write","open","mismatch","extra","read","close"} do
  roundtrip("changed\n",fault)
end
local many = string.rep("字",32768).."\r\nmore\r\n"
assert(roundtrip(many)==many)
print("PASS: 7 save failures, dirty status, original identity, long line and profile reload")
assert(roundtrip("a \t\n")=="a \t\n")
assert(roundtrip("测试\r\n")=="测试\r\n")
assert(roundtrip("")=="\n")
assert(roundtrip("a")=="a\n")
assert(roundtrip("a\nb\r\n")=="a\r\nb\r\n")
print("PASS: native document stream; LF, CRLF, empty, no final newline and mixed newlines")
if arg[3]=="--document-hex" then
  -- Inert bytes, no filename, evaluation, disk write or content in logs.
  local hex = assert(io.read(131073))
  assert(#hex>0 and #hex<=131072 and #hex%2==0 and not hex:find("[^0-9a-f]"))
  local input = hex:gsub("..",function(pair) return string.char(tonumber(pair,16)) end)
  local expected = input:gsub("\r\n","\n")
  if expected:sub(-1)~="\n" then expected=expected.."\n" end
  if input:find("\r\n",1,true) then expected=expected:gsub("\n","\r\n") end
  assert(roundtrip(input)==expected, "staged document does not match the expected line endings")
  print("PASS: staged document loaded")
end
