<script setup lang="ts">
import { ref } from 'vue'
const result = ref('尚未检查；开发 API 仅监听本机。')
async function check() {
  try {
    const response = await fetch('/api/health')
    result.value = response.ok ? JSON.stringify(await response.json()) : `HTTP ${response.status}`
  } catch { result.value = '无法连接 API；请确认本机开发服务已启动。' }
}
</script>
<template>
  <main>
    <h1>PiNet</h1>
    <p>工程基础开发中；尚未连接网关，也未启用网络管理功能。</p>
    <button @click="check">检查本机 API</button><p>{{ result }}</p>
  </main>
</template>
<style scoped>main { font-family: sans-serif; max-width: 60rem; margin: 4rem auto; padding: 1rem; }</style>
