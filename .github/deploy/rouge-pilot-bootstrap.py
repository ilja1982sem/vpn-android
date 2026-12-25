#!/usr/bin/python3 -I
"""One-time owner bootstrap for the individual pilot. No live restart here."""
import hashlib, os, re, shutil, subprocess, sys, tempfile, urllib.request, xml.etree.ElementTree as ET, zipfile
from pathlib import Path, PurePosixPath

BASE=Path('/var/lib/rouge-release')
APP=Path('/opt/rouge-registry')
SDK=Path('/opt/rouge-android-sdk/build-tools/37.0.0')
ROOT_URL='https://raw.githubusercontent.com/ilja1982sem/vpn-android/'
# Filled from the exact reviewed sources, not from data supplied by a remote caller.
FILES = {
    'rouge-individual/server/test_release_control.py': '1fc54324f60560229368e4a5d72f26f7652d837ada50d5bdadf7d9227908d48d',
    'rouge-individual/server/registry.py': '8f573b9caa59686502281deca3417a7b6befb57c0251e89e9d721218aae9789a',
    'rouge-individual/server/activation.py': '483241f29645f0e19f81795b72b0ca1d9f1c7a39af5a9f2d3c1328f0751693d2',
    'rouge-individual/server/gateway.py': '74865c1382ec3172835cd89839b51bb388eb086816f22f449444d1b6519aec24',
    'rouge-individual/server/deploy.py': '30f8c1e8f3663d736af1736e53434ec470940fb9c831873f22316af8ad269b6b',
    'rouge-individual/server/xray_sync.py': '414b23a2adbad8432d493d3f1917f432c430cafcf4477e4ba39029e6a39ff7e4',
    'rouge-individual/server/stats.py': '7a0ef02ab1e6b718da00d5493a75e67363646784d75dc2c6af657f96c2652189',
    'rouge-individual/server/personalize_android.py': 'aa8e860f91f1807a71875eb213d5d792bea3926e48490ba9bc5d7c3d53d295a3',
    'rouge-individual/server/nginx-locations.conf': '8bffe6e36d205fe7e21e8e8aa3b384b380b965a6855ad537d6b3ca97b25dda13',
    'rouge-individual/server/release_control.py': '095c20420fb4a23a96e961a0c6090ba68c5d9c455bc1be66143ee003605fa868',
    'rouge-individual/server/test_activation.py': 'f826bdc21a726c44de729d504b0c5621d3336d2ff9419590f431822821147b92',
    'rouge-individual/server/test_deploy.py': 'a2e17a759985e9aea7896c31a7ad186c66e37347c8b038e14c7d505103a8c218',
    'rouge-individual/server/test_gateway.py': 'b81369dda0482781a86b980fb84b2e2e392281e43da7dfa6f11a7c12864ee068',
    'rouge-individual/server/test_lifetime.py': 'cfc7fe1a1e854165bdf8c39e254d078fc17971febefe40838c3647058793b532',
    'rouge-individual/server/test_personalize_android.py': '9a63be2eccc0afb0956f33482f9cce2966e4faae584244bcdeb9edcf0778ea06',
    'rouge-individual/server/test_registry.py': 'e4e63dea76f2364152ad693eeb57a10b3fe556c000239f9ac4ba3a7c55e0e392',
    'rouge-individual/server/test_stats.py': 'bf9c8e4ab6a9afb4a35a6057fb22bddba8f5fdfc23d05e4455837ab45e74a07b',
    'rouge-individual/server/test_xray_local.py': '7101564a6cb30d1e70c51ce6f064cfc0a3c1ab7d0ef88bc815530d91a0d68490',
    'rouge-individual/server/test_xray_sync.py': '8ba2ff48c5259a3cf139e1c95f405072f350b6611027f224a4b00f03c786f8d1',
    '.github/deploy/rouge-ssh-gate.py': '8350c919cb3f38011b5cae127be7cc56bef6d46d02f04ac009d8d94f58c8066e',
}
ENV={'PATH':'/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin','HOME':'/root','LC_ALL':'C.UTF-8','DEBIAN_FRONTEND':'noninteractive'}

def run(args, timeout=300, **kw):
    return subprocess.run([str(x) for x in args],env=ENV,check=True,timeout=timeout,**kw)

def fetch(url, limit):
    with urllib.request.urlopen(url,timeout=45) as r:
        if r.status!=200: raise RuntimeError('Download failed')
        data=r.read(limit+1)
        if len(data)>limit: raise ValueError('Download exceeds bound')
        return data

def sdk_install():
    if all((SDK/n).is_file() for n in ('aapt2','apksigner','zipalign')):
        return
    if SDK.exists(): raise RuntimeError('Incomplete existing SDK directory; refusing overwrite')
    # Google publishes archive size and checksum via its official HTTPS SDK repository.
    package=None
    for name in ('repository2-3.xml','repository2-1.xml'):
        try:
            root=ET.fromstring(fetch('https://dl.google.com/android/repository/'+name,16*1024*1024))
        except Exception: continue
        def local(e): return e.tag.rsplit('}',1)[-1]
        for el in root.iter():
            if local(el)=='remotePackage' and el.get('path')=='build-tools;37.0.0':
                for archive in el.iter():
                    if local(archive)!='archive': continue
                    fields={local(x):x.text for x in archive.iter()}
                    if fields.get('host-os')=='linux' and fields.get('host-bits','64')=='64' and fields.get('url'):
                        package=fields;break
                if package: break
        if package:break
    if not package: raise RuntimeError('Pinned Android build tools absent from official repository')
    name=package['url']; size=int(package['size']); checksum=package['checksum'].lower()
    if not re.fullmatch(r'[A-Za-z0-9._-]+\.zip',name) or not 1<=size<=300*1024*1024 or not re.fullmatch(r'[a-f0-9]{40}|[a-f0-9]{64}',checksum):
        raise RuntimeError('Unexpected official SDK archive metadata')
    SDK.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=SDK.parent) as tmp:
        tmp=Path(tmp); archive=tmp/'tools.zip';unpacked=tmp/'unpacked';unpacked.mkdir()
        run(['curl','--fail','--silent','--show-error','--location','--proto','=https','--max-time','180',
             'https://dl.google.com/android/repository/'+name,'--output',archive],timeout=200)
        with archive.open('rb') as f: digest=hashlib.file_digest(f,'sha1' if len(checksum)==40 else 'sha256').hexdigest()
        if archive.stat().st_size!=size or digest!=checksum: raise RuntimeError('SDK checksum mismatch')
        with zipfile.ZipFile(archive) as z:
            for info in z.infolist():
                path=PurePosixPath(info.filename)
                mode=(info.external_attr>>16)&0o170000
                if path.is_absolute() or '..' in path.parts or mode==0o120000: raise ValueError('Unsafe SDK archive entry')
                z.extract(info,unpacked)
                dest=unpacked.joinpath(*path.parts)
                if dest.is_file(): dest.chmod(0o755 if ((info.external_attr>>16)&0o111) else 0o644)
        hits=list(unpacked.rglob('zipalign'))
        if len(hits)!=1 or not all((hits[0].parent/n).is_file() for n in ('apksigner','aapt2')):
            raise RuntimeError('SDK archive layout changed')
        for n in ('zipalign','aapt2','apksigner'): (hits[0].parent/n).chmod(0o755)
        os.replace(hits[0].parent,SDK)
    run([SDK/'aapt2','version']);run([SDK/'apksigner','version'])
    print('ROUGE_ANDROID_TOOLS_READY',flush=True)

def sudoers_install():
    content='rouge-deploy ALL=(root) NOPASSWD: '+', '.join('/usr/local/sbin/rouge-release-control '+c for c in ('public','android','windows','activate'))+'\n'
    dest=Path('/etc/sudoers.d/rouge-release');temp=Path('/etc/sudoers.d/.rouge-release.tmp')
    temp.write_text(content);temp.chmod(0o440)
    try: run(['visudo','-cf',temp]);os.replace(temp,dest);run(['visudo','-c'])
    finally:temp.unlink(missing_ok=True)

def main():
    if os.geteuid()!=0 or len(sys.argv)!=3 or not re.fullmatch('[a-f0-9]{40}',sys.argv[1]) or sys.argv[2]!='--approve-pilot-restart':
        raise PermissionError('Owner must approve the one-time pilot restart explicitly')
    os.umask(0o077)
    ref=sys.argv[1]
    if not APP.is_dir() or not Path('/usr/local/sbin/rouge-ssh-gate').is_file(): raise RuntimeError('Inactive preparation must be completed first')
    if (BASE/'activated').exists(): raise RuntimeError('Pilot already activated; no implicit restart')
    for u in ('rouge-gateway.service','rouge-stats.timer'):
        if subprocess.run(['systemctl','is-active','--quiet',u],env=ENV).returncode==0: raise RuntimeError('Unexpected active personal service')
    with tempfile.TemporaryDirectory(prefix='rouge-pilot-bootstrap-',dir='/root') as td:
        stage=Path(td)
        for relative,digest in FILES.items():
            raw=fetch(ROOT_URL+ref+'/'+relative,512*1024)
            if hashlib.sha256(raw).hexdigest()!=digest: raise RuntimeError('Pinned source checksum mismatch: '+relative)
            dst=stage/relative;dst.parent.mkdir(parents=True,exist_ok=True);dst.write_bytes(raw)
        server=stage/'rouge-individual/server'
        run(['python3','-m','unittest','discover','-v'],cwd=server,timeout=90)
        run(['apt-get','update'],timeout=300)
        run(['apt-get','install','-y','--no-install-recommends','openjdk-21-jre-headless','python3-cryptography','curl','ca-certificates'],timeout=480)
        sdk_install()
        # Existing units and legacy files are left untouched. Install reviewed service code.
        for n in ('registry.py','activation.py','gateway.py','deploy.py','xray_sync.py','stats.py','personalize_android.py','nginx-locations.conf'):
            run(['install','-o','root','-g','root','-m','0644',server/n,APP/n])
        run(['install','-o','root','-g','root','-m','0755',server/'release_control.py','/usr/local/sbin/rouge-release-control'])
        run(['/usr/local/sbin/rouge-release-control','init'],timeout=180)
        sudoers_install()
        BASE.mkdir(mode=0o700,exist_ok=True)
        (BASE/'approve-pilot').write_text('one-time pilot deployment explicitly approved\n')
        (BASE/'approve-pilot').chmod(0o600)
        # Activate gate last, after all checks and approval. The SSH login remains forced-command.
        run(['install','-o','root','-g','root','-m','0755',stage/'.github/deploy/rouge-ssh-gate.py','/usr/local/sbin/rouge-ssh-gate'])
        run(['systemctl','is-active','--quiet','xray'])
        run(['nginx','-t'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        print('ROUGE_PILOT_BOOTSTRAP_READY (no live restart yet)',flush=True)
if __name__=='__main__':
    try: main()
    except Exception as error:
        print('Pilot bootstrap stopped:',type(error).__name__,str(error),file=sys.stderr)
        sys.exit(1)
