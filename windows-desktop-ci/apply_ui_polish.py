import pathlib,sys
root=pathlib.Path(sys.argv[1])
def once(s,a,b):
    if s.count(a)!=1: raise RuntimeError('UI patch context mismatch: '+a[:100])
    return s.replace(a,b,1)
p=root/'main_windows.go';s=p.read_text(encoding='utf-8')
s=once(s,'switch m {\n','''switch m {
\tcase 0x0020: // WM_SETCURSOR, including messages forwarded by child BUTTON controls.
\t\tif lp&0xffff == 1 && wp != 0 && call(u, "GetParent", wp) == h && call(u, "IsWindowEnabled", wp) != 0 && call(u, "IsWindowVisible", wp) != 0 {
\t\t\tswitch call(u, "GetDlgCtrlID", wp) {
\t\t\tcase 101, 102, 103, 110, 111, 112, 113, 114, 115, 116, 117, 118, 121, 122, 123, 124:
\t\t\t\tif hand := call(u, "LoadCursorW", 0, 32649); hand != 0 { // IDC_HAND
\t\t\t\t\tcall(u, "SetCursor", hand)
\t\t\t\t\treturn 1
\t\t\t\t}
\t\t\t}
\t\t}
''')
s=once(s,'301, 433, 46, 28, 113)','297, 431, 50, 32, 113)')
p.write_text(s,encoding='utf-8')
p=root/'ui_windows.go';s=p.read_text(encoding='utf-8')
s=once(s,'\t"encoding/json"\n','\t"encoding/json"\n\t"math"\n')
a=s.index('func toggleDraw(');b=s.index('func drawButton(',a)
s=s[:a]+'''// Draw the vector artwork into a 3x offscreen bitmap, then downsample.
// This keeps the native Win32 layout, DPI scaling and keyboard focus intact.
func smoothGlyph(dc uintptr, r rect, draw func(uintptr, rect, int)) {
 width,height:=int(r.right-r.left),int(r.bottom-r.top)
 if width<=0||height<=0{return}
 const n=3
 mem:=call(g,"CreateCompatibleDC",dc)
 if mem==0{draw(dc,r,1);return}
 defer call(g,"DeleteDC",mem)
 bmp:=call(g,"CreateCompatibleBitmap",dc,uintptr(width*n),uintptr(height*n))
 if bmp==0{draw(dc,r,1);return}
 defer call(g,"DeleteObject",bmp)
 old:=call(g,"SelectObject",mem,bmp)
 if old==0||old==^uintptr(0){draw(dc,r,1);return}
 defer call(g,"SelectObject",mem,old)
 local:=rect{0,0,int32(width*n),int32(height*n)}
 fill(mem,local,palette().bg)
 draw(mem,local,n)
 previous:=call(g,"SetStretchBltMode",dc,4) // HALFTONE
 var origin point
 call(g,"SetBrushOrgEx",dc,0,0,uintptr(unsafe.Pointer(&origin)))
 ok:=call(g,"StretchBlt",dc,uintptr(r.left),uintptr(r.top),uintptr(width),uintptr(height),mem,0,0,uintptr(width*n),uintptr(height*n),0x00CC0020)
 call(g,"SetBrushOrgEx",dc,uintptr(origin.x),uintptr(origin.y),0)
 if previous!=0{call(g,"SetStretchBltMode",dc,previous)}
 if ok==0{draw(dc,r,1)}
}
func glyphLine(dc uintptr,c uintptr,width int,pts ...point){
 if len(pts)<2{return}
 pen:=call(g,"CreatePen",0,uintptr(width),c)
 if pen==0{return}
 old:=call(g,"SelectObject",dc,pen)
 call(g,"MoveToEx",dc,uintptr(pts[0].x),uintptr(pts[0].y),0)
 for _,pt:=range pts[1:]{call(g,"LineTo",dc,uintptr(pt.x),uintptr(pt.y))}
 call(g,"SelectObject",dc,old);call(g,"DeleteObject",pen)
}
func glyphShape(dc uintptr,r rect,stroke,bg uintptr,width int,ellipse bool,radius int){
 pen:=call(g,"CreatePen",0,uintptr(width),stroke)
 brush:=call(g,"CreateSolidBrush",bg)
 if pen==0||brush==0{if pen!=0{call(g,"DeleteObject",pen)};if brush!=0{call(g,"DeleteObject",brush)};return}
 op:=call(g,"SelectObject",dc,pen);ob:=call(g,"SelectObject",dc,brush)
 if ellipse{call(g,"Ellipse",dc,uintptr(r.left),uintptr(r.top),uintptr(r.right),uintptr(r.bottom))}else{call(g,"RoundRect",dc,uintptr(r.left),uintptr(r.top),uintptr(r.right),uintptr(r.bottom),uintptr(radius),uintptr(radius))}
 call(g,"SelectObject",dc,op);call(g,"SelectObject",dc,ob);call(g,"DeleteObject",pen);call(g,"DeleteObject",brush)
}
func toggleDraw(dc uintptr,x,y int32,on,disabled bool,p colors){
 r:=rect{x,y,x+int32(px(46)),y+int32(px(26))}
 smoothGlyph(dc,r,func(h uintptr,b rect,n int){
  v:=func(a int)int32{return int32(px(a)*n)}
  track:=p.line
  thumb:=uintptr(0xFFFFFF)
  if on{track=p.accent}
  if disabled{if on{track=0x0038297E};thumb=p.muted}
  glyphShape(h,rect{b.left+v(1),b.top+v(1),b.right-v(1),b.bottom-v(1)},track,track,int(v(1)),false,int(v(24)))
  left:=b.left+v(4);if on{left=b.right-v(22)}
  glyphShape(h,rect{left,b.top+v(4),left+v(18),b.top+v(22)},thumb,thumb,int(v(1)),true,0)
 })
}
func drawNavGlyph(dc uintptr,cx,cy int32,id uint32,c uintptr,p colors){
 v:=func(a int)int32{return int32(px(a))}
 smoothGlyph(dc,rect{cx-v(15),cy-v(15),cx+v(15),cy+v(15)},func(h uintptr,b rect,n int){
  cx,cy:=(b.left+b.right)/2,(b.top+b.bottom)/2
  z:=func(a int)int32{return int32(px(a)*n)}
  pt:=func(x,y int)point{return point{cx+z(x),cy+z(y)}}
  stroke:=int(math.Max(1,math.Round(float64(px(2)*n)*0.82)))
  l:=func(pts ...point){glyphLine(h,c,stroke,pts...)}
  switch id{
  case 110:
   l(pt(-11,-1),pt(0,-11),pt(11,-1));l(pt(-8,-3),pt(-8,10),pt(-3,10),pt(-3,3),pt(3,3),pt(3,10),pt(8,10),pt(8,-3))
  case 111:
   l(pt(-12,0),pt(-7,0),pt(-3,-8),pt(2,9),pt(6,-2),pt(12,-2))
  case 112:
   // A proper six-tooth cog, not the previous crosshair glyph.
   pts:=make([]point,0,25)
   for i:=0;i<=24;i++{j:=i%24;angle:=float64(j)*2*math.Pi/24-math.Pi/2;radius:=9.0;if j%4==1||j%4==2{radius=11.5};pts=append(pts,point{cx+int32(math.Round(float64(scale*n)/96*radius*math.Cos(angle))),cy+int32(math.Round(float64(scale*n)/96*radius*math.Sin(angle)))})}
   l(pts...)
   glyphShape(h,rect{cx-z(4),cy-z(4),cx+z(4),cy+z(4)},c,p.bg,stroke,true,0)
  }
 })
}
'''+s[b:]
a=s.index('\tcase 101:\n',s.index('func drawButton('));b=s.index('\tcase 123:',a)
s=s[:a]+'''	case 101:
        smoothGlyph(dc,r,func(h uintptr,b rect,n int){
            cx,cy:=(b.left+b.right)/2,(b.top+b.bottom)/2
            v:=func(a int)int32{return int32(px(a)*n)}
            oc:=p.line;if connected{oc=p.green}
            glyphShape(h,rect{cx-v(102),cy-v(102),cx+v(102),cy+v(102)},oc,p.bg,int(v(1)),true,0)
            bc,ic:=p.bg,p.accent;if connected{bc,ic=p.accent,0xffffff};if busy{ic=p.muted}
            glyphShape(h,rect{cx-v(90),cy-v(90),cx+v(90),cy+v(90)},p.accent,bc,int(v(1)),true,0)
            pen:=call(g,"CreatePen",0,uintptr(v(3)),ic)
            if pen!=0{
                old:=call(g,"SelectObject",h,pen)
                call(g,"Arc",h,uintptr(cx-v(24)),uintptr(cy-v(24)),uintptr(cx+v(24)),uintptr(cy+v(24)),uintptr(cx-v(13)),uintptr(cy-v(19)),uintptr(cx+v(13)),uintptr(cy-v(19)))
                call(g,"SelectObject",h,old);call(g,"DeleteObject",pen)
            }
            glyphLine(h,ic,int(v(3)),point{cx,cy-v(29)},point{cx,cy})
        })
'''+s[b:]
s=once(s,'\t\ttoggleDraw(dc, cx-v(21), cy-v(12), settings.Full, p)','\t\ttoggleDraw(dc, cx-v(23), cy-v(13), settings.Full, d.state&4!=0, p)')
s=once(s,'\t\ttoggleDraw(dc, r.right-v(44), cy-v(12), states[d.id-114], p)','\t\ttoggleDraw(dc, r.right-v(48), cy-v(13), states[d.id-114], d.state&4!=0, p)')
a=s.index('\t\tcy -= v(11)');b=s.index('\n\t\tnames := []string{"Главная"',a)
s=s[:a]+'\t\tcy -= v(12)\n\t\tdrawNavGlyph(dc,cx,cy,d.id,c,p)'+s[b:]
p.write_text(s,encoding='utf-8')
print('Applied native hand cursor, antialiased navigation icons and pill switches')
