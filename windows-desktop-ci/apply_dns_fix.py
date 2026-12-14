import pathlib,sys
p=pathlib.Path(sys.argv[1])/'core.go'
s=p.read_text(encoding='utf-8')
changes=[
('func dnsProbe(ctx context.Context) (string, error) {','func validDNSID(id string) bool {\n\treturn regexp.MustCompile(`^[0-9a-fA-F]{1,32}$`).MatchString(id)\n}\nfunc dnsProbe(ctx context.Context) (string, error) {'),
('!regexp.MustCompile(`^[0-9]{1,20}$`).MatchString(id)','!validDNSID(id)'),
('"+id+"?json", "tcp4")','"+id+"?json=2", "tcp4")'),
('info := strings.TrimSpace(str(r["asn"]) + " " + str(r["country_name"]))','asn := ""\n\t\t\tif r["asn"] != nil { asn = fmt.Sprint(r["asn"]) }\n\t\t\tinfo := strings.TrimSpace(asn + " " + str(r["country_name"]))')
]
for old,new in changes:
 if s.count(old)!=1: raise RuntimeError('DNS patch context mismatch')
 s=s.replace(old,new,1)
p.write_text(s,encoding='utf-8',newline='\n')
print('DNS compatibility changes applied')
