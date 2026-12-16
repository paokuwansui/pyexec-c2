import { sha256File } from './sha256'

self.onmessage = async (event) => {
  const { id, file } = event.data || {}
  try {
    const hash = await sha256File(file)
    self.postMessage({ id, hash })
  } catch (error) {
    self.postMessage({ id, error: String(error?.message || error || 'sha256 failed') })
  }
}
