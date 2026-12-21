import {execFileSync} from 'node:child_process'
import {createHash} from 'node:crypto'
import {existsSync,mkdirSync,mkdtempSync,renameSync,rmSync,writeFileSync} from 'node:fs'
const destination='.deps/garaga'
if(!existsSync(destination)){
  mkdirSync('.deps',{recursive:true})
  const tmp=mkdtempSync('.deps/source-')
  try{
    const response=await fetch('https://codeload.github.com/keep-starknet-strange/garaga/tar.gz/refs/tags/v1.1.0')
    if(!response.ok)throw Error('Garaga download failed')
    const data=Buffer.from(await response.arrayBuffer())
    if(createHash('sha256').update(data).digest('hex')!=='7422d4f705b31631a680fe51e41b1c82e09d7377390e670c2504fe95aed0fb89')throw Error('Garaga digest mismatch')
    writeFileSync(tmp+'/source.tar.gz',data)
    mkdirSync(tmp+'/src')
    execFileSync('tar',['-xzf',tmp+'/source.tar.gz','--strip-components=1','-C',tmp+'/src'])
    renameSync(tmp+'/src',destination)
  }finally{rmSync(tmp,{recursive:true,force:true})}
}
