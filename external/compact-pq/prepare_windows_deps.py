"""Create a private native dependency prefix from the exact qualified headers/DLLs.

Run in an x64 Visual Studio developer shell after independently verifying the
signed packages in windows-dependencies.json. No download or installation occurs.
"""
import argparse,hashlib,json,os,re,shutil,subprocess
from pathlib import Path

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--gmp-prefix',type=Path,required=True)
    parser.add_argument('--mpfr-prefix',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if os.name!='nt':parser.error('Use a native Windows x64 Visual Studio developer shell.')
    output=args.output.resolve()
    if output.exists():parser.error('Output must be a new directory; existing dependencies are never overwritten.')
    dumpbin=shutil.which('dumpbin.exe');lib=shutil.which('lib.exe')
    if not dumpbin or not lib:parser.error('dumpbin.exe and lib.exe are required on PATH.')
    pins=json.loads(Path(__file__).with_name('windows-dependencies.json').read_text())
    files={};exports={}
    for component,prefix in [('gmp',args.gmp_prefix),('mpfr',args.mpfr_prefix)]:
        prefix=prefix.resolve()
        if prefix==output or prefix in output.parents or output in prefix.parents:
            parser.error('Output must be separate from both source prefixes.')
        for relative,expected in pins['packages'][component]['files'].items():
            source=prefix/relative;raw=source.read_bytes()
            if hashlib.sha256(raw).hexdigest()!=expected:parser.error('Dependency hash mismatch: '+str(source))
            files[relative]=raw
            if source.suffix.lower()=='.dll':
                text=subprocess.check_output([dumpbin,'/nologo','/exports',str(source)],text=True)
                names=re.findall(r'^\s+\d+\s+[0-9A-F]+\s+[0-9A-F]+\s+(\S+)',text,re.M)
                if not names:parser.error('No DLL exports: '+str(source))
                exports[source.name]=names
    # All input hashes and export tables are checked before creating the prefix.
    output.mkdir(parents=True,exist_ok=False)
    for relative,raw in files.items():
        path=output/relative;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    (output/'lib').mkdir()
    for dll,names in exports.items():
        definition=output/'lib'/(dll+'.def')
        definition.write_text('LIBRARY '+dll+'\nEXPORTS\n'+'\n'.join(names)+'\n')
        subprocess.run([lib,'/nologo','/machine:x64','/def:'+str(definition),'/out:'+str(output/'lib'/(dll+'.lib'))],check=True)
    receipt={p.relative_to(output).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in output.rglob('*') if p.is_file()}
    (output/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
    print('Prepared native dependency prefix:',output)

if __name__=='__main__':main()
