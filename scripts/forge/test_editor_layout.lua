-- Headless checks: only the two Forge source files are loaded.
local root = "bridge/forge/workbench/lite-xl/"
local invoked, labels, bar, doc_view = {}, {}, nil, nil
local old = function() error("no external process permitted") end
os.execute, io.popen = old, old
SCALE, DATADIR = 1, "fixture"
local function font(w)
  return {
    get_width = function(_, s)
      local result = 0
      for _, c in utf8.codes(s) do result = result + (c < 128 and w or 2*w) end
      return result
    end,
    get_height = function() return w * 2 end
  }
end
local style = { font=font(7), code_font=font(8), big_font=font(21) }
local config = { plugins = {}, ignore_files = {} }
local common = {}
local api = { project_dir = "D:\\项目", root_view = {root_node = {update_layout=function() end}} }
local node = { split = function(_,side,view) assert(side=="up"); bar=view end }
function api.root_view.root_node:get_node_for_view(view)
  if node.active_view == view then return node end
end
function api.root_view:get_primary_node() return node end
function api.set_active_view(v) api.active_view = v end
local base = {}
function base:extend()
  return setmetatable({}, {__index=self, __call=function(cls)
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
package.loaded["core.style"] = style
package.loaded["core.common"] = common
package.loaded["core.config"] = config
package.loaded["core.command"] = {perform=function(name)
  if name=="doc:save" then assert(api.active_view==doc_view) end
  invoked[#invoked+1]=name
end}
dofile(root.."init.lua")
assert(config.plugins.recore==false and config.plugins.lsp==false and config.plugins.treeview.size>0)
local ui = dofile(root.."plugins/forge_editor.lua")
local long = string.rep("中A文", 65)..".ts"
for w=0,200 do
  local fitted = ui.fit(style.font,long,w)
  assert(utf8.len(fitted) and style.font:get_width(fitted)<=w)
end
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
doc_view={doc={abs_filename="D:\\项目\\测试\\"..long, is_dirty=function() return true end}}
node.active_view=doc_view
for _,s in ipairs{1,1.25,1.5,1.75,2} do
  for _,w in ipairs{0,8,30,96,240,480,680,960,1280,1920} do draw(w,s) end
end
assert(#invoked==0 and ui.active_doc()==doc_view)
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
