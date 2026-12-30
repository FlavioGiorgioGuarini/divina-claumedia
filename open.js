// Public, self-contained bootstrap. All game data including its file index is encrypted.
const deny = () => {
  const panel = document.createElement('main')
  panel.dataset.access = 'denied'
  panel.setAttribute('role','alert')
  panel.textContent = 'Accesso non disponibile. Apri il link privato completo, inclusa la parte dopo il simbolo #. Se il problema persiste, riprova con una connessione stabile.'
  const heading = document.querySelector('body > header')
  const footer = document.querySelector('body > footer')
  document.body.replaceChildren(...(heading?[heading]:[]),panel,...(footer?[footer]:[]))
  history.replaceState(null, '', location.pathname)
}
window.addEventListener('hashchange', () => location.reload())

async function open() {
  const token = location.hash.slice(1)
  if (!isSecureContext || !crypto.subtle || !/^[\w-]{43}$/.test(token)) throw Error()
  const raw = atob(token.replaceAll('-', '+').replaceAll('_', '/') + '=')
  if (btoa(raw).replaceAll('+','-').replaceAll('/','_').slice(0,-1) !== token) throw Error()
  const key = await crypto.subtle.importKey('raw', Uint8Array.from(raw, c => c.charCodeAt(0)), 'AES-GCM', false, ['decrypt'])
  const decoder = new TextDecoder('utf-8', {fatal:true})
  const encoder = new TextEncoder()
  async function block(id) {
    if (!/^(entry|[0-9a-f]{32})$/.test(id)) throw Error()
    const response = await fetch('./'+id+'.bin', {
      cache:'no-store', credentials:'omit', referrerPolicy:'no-referrer', redirect:'error'
    })
    if (!response.ok) throw Error()
    const packet = new Uint8Array(await response.arrayBuffer())
    if (packet.byteLength < 29 || packet.byteLength > 1048604) throw Error()
    return crypto.subtle.decrypt({
      name:'AES-GCM', iv:packet.subarray(0,12), tagLength:128,
      additionalData:encoder.encode('dc1/'+id)
    }, key, packet.subarray(12))
  }
  const index = JSON.parse(decoder.decode(await block('entry')))
  if (index.version !== 1) throw Error()
  document.querySelector('main[role=status]').textContent = 'Si apre la Selva…'
  // Bound in-flight requests across the whole game, including concurrent
  // meshes, score and video. Never persist plaintext or reuse revoked URLs.
  const limit=navigator.connection?.saveData?2:4
  const queue=[]
  let active=0
  async function packet(id) {
    if(active===limit)await new Promise(ready=>queue.push(ready))
    else active++
    try{return await block(id)}
    finally {
      if(queue.length)queue.shift()()
      else active--
    }
  }
  async function read(path) {
    if (!Object.hasOwn(index.files,path)) throw Error()
    const {parts,type,size} = index.files[path]
    const bytes=[]
    // A window allows a short request to join a long transfer promptly.
    for (let i=0;i<parts.length;i+=limit) {
      const row=await Promise.all(parts.slice(i,i+limit).map(packet))
      bytes.push(...row)
    }
    const result = new Blob(bytes,{type})
    if (result.size !== size) throw Error()
    return result
  }
  const page = new DOMParser().parseFromString(await (await read('index.html')).text(),'text/html')
  page.querySelectorAll('script,link,base').forEach(el => el.remove())
  const styles=[]
  for (const name of index.styles){
    const sheet=document.createElement('style')
    sheet.textContent=await (await read(name)).text()
    styles.push(sheet)
  }
  const bundle=await read(index.module)
  const flights=new Map()
  let failed=false
  const stop = () => {
    if(!failed){
      failed=true
      deny()
      location.reload()
    }
    throw Error('Contenuto non disponibile')
  }
  Object.defineProperty(window,'dcAsset',{value:async path=>{
    try {
      if(failed || !Object.hasOwn(index.files,path) || !index.files[path].asset) throw Error()
      if(!flights.has(path))flights.set(path,read(path).finally(()=>flights.delete(path)))
      const file=await flights.get(path)
      if(!failed) return URL.createObjectURL(file)
    } catch { /* Deny access even when the game catches media load errors. */ }
    return stop()
  }})
  document.title=page.title
  document.documentElement.lang=page.documentElement.lang || 'it'
  const viewport=page.querySelector('meta[name=viewport]')
  if(viewport)document.querySelector('meta[name=viewport]').content=viewport.content
  document.head.append(...page.head.querySelectorAll('style'),...styles)
  document.querySelector('#access-style')?.remove()
  document.body.replaceWith(page.body)
  const url=URL.createObjectURL(bundle)
  try {
    await import(url)
    if(!failed)document.documentElement.dataset.access='open'
  } catch {stop()} finally {URL.revokeObjectURL(url)}
}
open().catch(deny)
