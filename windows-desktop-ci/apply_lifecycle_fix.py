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
# CTRL_BREAK sent to group zero also hits the attached GUI. NULL/TRUE ignores
# CTRL_C only. Use CTRL_C, verify ignore is enabled, and fall back to killing
# only the owned child if graceful shutdown is not available.
old='''\tif call(k, "AttachConsole", pid) != 0 {
\t\tcall(k, "SetConsoleCtrlHandler", 0, 1)
\t\tcall(k, "GenerateConsoleCtrlEvent", 1, 0)
\t\tcall(k, "FreeConsole")
\t\tcall(k, "SetConsoleCtrlHandler", 0, 0)
\t\tselect {
\t\tcase <-d:
\t\t\treturn
\t\tcase <-time.After(4 * time.Second):
\t\t}
\t}'''
new='''\tif call(k, "AttachConsole", pid) != 0 {
\t\tsent := false
\t\tif call(k, "SetConsoleCtrlHandler", 0, 1) != 0 {
\t\t\tsent = call(k, "GenerateConsoleCtrlEvent", 0, 0) != 0
\t\t\t// Retain the ignore attribute until detached from the child console.
\t\t\tcall(k, "FreeConsole")
\t\t\tcall(k, "SetConsoleCtrlHandler", 0, 0)
\t\t} else {
\t\t\tcall(k, "FreeConsole")
\t\t}
\t\tif sent {
\t\t\tselect {
\t\t\tcase <-d:
\t\t\t\treturn
\t\t\tcase <-time.After(4 * time.Second):
\t\t\t}
\t\t}
\t}'''
s=once(s,old,new)
p.write_text(s,encoding='utf-8',newline='\n')
print('Applied non-modal lifecycle and CLI unlock fixes')
