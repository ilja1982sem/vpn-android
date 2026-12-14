import pathlib,sys
root=pathlib.Path(sys.argv[1])
p=root/'main_windows.go'
s=p.read_text(encoding='utf-8')
changes=[
('''                    wasBusy := busy
'''.replace('                    ','\t'*5), ''),
]
# Exact matching guards against silently patching a different source revision.
def once(s,old,new):
 if s.count(old)!=1: raise RuntimeError('lifecycle patch context mismatch')
 return s.replace(old,new,1)
s=once(s,'\t\t\t\t\twasBusy := busy\n','')
s=once(s,'\t\t\t\t\tif !wasBusy {\n\t\t\t\t\t\tbox(hwnd, "VPN аварийно отключён. Блокировка сохранена; повторите подключение.")\n\t\t\t\t\t}\n','')
# Automatic crash notification must not block the state transition in the UI thread.
s=once(s,'\t\t\t\tbox(hwnd, e.Error())\n\t\t\t\tapply()','\t\t\t\tapply()')
s=once(s,'\t\t\t\tbox(hwnd, err.Error())\n\t\t\t\tapply()','\t\t\t\ttext(output, "Ошибка отключения: "+err.Error())\n\t\t\t\tapply()')
# Emergency CLI must run before single-instance handling, otherwise a live GUI swallows it.
start=s.index('\tif len(os.Args) > 1 && os.Args[1] == "--unlock" {')
end=s.index('\n\tvar e error',start)
block=s[start:end]
s=s[:start]+s[end:]
anchor='\tmutex, _, me := k.NewProc("CreateMutexW").Call'
if s.count(anchor)!=1: raise RuntimeError('mutex anchor')
s=s.replace(anchor,block+'\n'+anchor,1)
p.write_text(s,encoding='utf-8',newline='\n')
print('Applied non-modal lifecycle and CLI unlock fixes')
