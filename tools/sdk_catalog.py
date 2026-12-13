from pathlib import Path
import re,json
import sys
folder = Path(sys.argv[1]) if len(sys.argv)>1 else Path('C:/Program Files (x86)/Windows Kits/10/Include/10.0.26100.0/um')
if not folder.is_dir():
    raise SystemExit('Specify an installed Windows SDK um include directory.')
groups = {
'kernel32 kernelbase': 'errhandlingapi processthreadsapi fileapi handleapi sysinfoapi processenv stringapiset libloaderapi timezoneapi synchapi heapapi profileapi',
'advapi32 sechost': 'winsvc winreg',
'user32': 'winuser',
'ole32 combase': 'combaseapi',
}
items={}
for libs,files in groups.items():
 for file in files.split():
  p=folder/(file+'.h')
  if not p.exists():continue
  s=p.read_text(encoding="latin1")
  for m in re.finditer(r'(?m)^([A-Z][A-Z_0-9]*)\s+(?:WINAPI|APIENTRY)\s+(\w+)\s*\(([^;{}]{0,2048})\s*\);',s):
   ret,name,args=m.groups()
   if name.startswith(('_','Internal')):continue
   args=re.sub(r'_\w+_(?:\([^()]*\))?\s+', '', args)
   args=re.sub(r'__out_data_source\(FILE\)', '', args)
   args=' '.join(args.split())
   if args.lower()=='void':args=''
   if args and not all(re.fullmatch(r'(?:(?:CONST|const) )?[A-Z][A-Z0-9_]*[*]?(?: const)?\s+[*]*\w+',a.strip()) for a in args.split(',')):continue
   items[name]=[libs,ret,args,file+'.h']
print(len(items))
for n in ('CreateServiceW','WriteFile','CloseHandle','GetLastError','GetProcAddress','GetFileSize','GetSystemTime','ReadFile','LoadLibraryW','RegSetValueExW'):
 print(n,items.get(n))
Path('assets/prototypes.json').write_text(json.dumps(items,sort_keys=True,indent=1))

