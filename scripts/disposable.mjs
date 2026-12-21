import {deployAccount,setup} from './deployer.mjs'
const role=await setup()
console.log('Sepolia deployer',role.address)
if(process.argv.includes('--deploy')){
  const tx=await deployAccount(role)
  if(tx)console.log('Deployed',tx)
}
