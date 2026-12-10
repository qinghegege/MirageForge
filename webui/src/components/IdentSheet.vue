<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (c) 2025-2026 jjh138792 -->
<template>
  <div class="mode-sheet-backdrop" @click.self="emit('close')">
    <div class="mode-sheet liquid-glass liquid-glass-elevated">
      <div class="sheet-head">
        <div>
          <h3>标识符伪装</h3>
          <p>只对当前应用生效；留空则由种子派生（永久稳定），点 ↻ 生成新值</p>
        </div>
        <button class="sheet-close tactile-press" @click="emit('close')">
          <X :size="16" />
        </button>
      </div>

      <div style="max-height: 54vh; overflow-y: auto; padding-right: 2px">
        <div style="display: flex; align-items: baseline; gap: 8px; margin: 4px 0 8px">
          <span style="font-size: 11px; font-weight: 700; padding: 2px 8px; border-radius: 8px; background: rgba(80, 200, 140, 0.18); color: #2e9e6b">
            零脏页 · 挂载层
          </span>
          <span style="font-size: 10px; opacity: 0.55">私有命名空间内覆写，不常驻 so</span>
        </div>
        <div v-for="it in mountItems" :key="it.key" style="margin-bottom: 12px">
          <div style="display: flex; align-items: center; gap: 10px">
            <span style="flex: 1; font-size: 13px; font-weight: 600">{{ it.label }}</span>
            <span style="font-size: 10px; opacity: 0.5">{{ it.hint }}</span>
            <button class="ident-sw" :class="{ on: on[it.key] }" @click="toggle(it.key)">
              <span class="ident-sw-knob"></span>
            </button>
          </div>
          <div v-if="on[it.key]" style="display: flex; gap: 8px; margin-top: 6px">
            <input v-model="vals[it.key]" class="liquid-input ident-input" placeholder="留空 = 按种子派生" />
            <button class="btn-ovr-clear tactile-press" @click="roll(it)">↻</button>
          </div>
        </div>

        <div style="display: flex; align-items: baseline; gap: 8px; margin: 14px 0 8px">
          <span style="font-size: 11px; font-weight: 700; padding: 2px 8px; border-radius: 8px; background: rgba(255, 170, 60, 0.18); color: #c47c12">
            进程内 Hook
          </span>
          <span style="font-size: 10px; opacity: 0.55">值由系统服务返回，需 Hook 引擎</span>
        </div>
        <div v-for="it in hookItems" :key="it.key" style="margin-bottom: 12px">
          <div style="display: flex; align-items: center; gap: 10px">
            <span style="flex: 1; font-size: 13px; font-weight: 600">{{ it.label }}</span>
            <span style="font-size: 10px; opacity: 0.5">{{ it.hint }}</span>
            <button class="ident-sw" :class="{ on: on[it.key] }" @click="toggle(it.key)">
              <span class="ident-sw-knob"></span>
            </button>
          </div>
          <div v-if="on[it.key]" style="display: flex; gap: 8px; margin-top: 6px">
            <input v-model="vals[it.key]" class="liquid-input ident-input" placeholder="留空 = 按种子派生" />
            <button class="btn-ovr-clear tactile-press" @click="roll(it)">↻</button>
          </div>
        </div>
      </div>

      <div class="ovr-actions" style="margin-top: 10px">
        <button class="btn-ovr-clear tactile-press" @click="rollAll">全部随机</button>
        <button class="btn-ovr-save tactile-press" @click="save">保存</button>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { reactive } from 'vue';
import { X } from 'lucide-vue-next';
import {
  IDENT_ITEMS,
  IDENT_MOUNT_ITEMS,
  IDENT_HOOK_ITEMS,
  parseIdentState,
  buildIdentState,
  type IdentItem,
} from '../store/identItems';

const props = defineProps<{ enabledText: string; customText: string }>();
const emit = defineEmits<{
  (e: 'close'): void;
  (e: 'save', payload: { enabled: string; custom: string }): void;
}>();

const mountItems = IDENT_MOUNT_ITEMS;
const hookItems = IDENT_HOOK_ITEMS;

const init = parseIdentState(props.enabledText, props.customText);
const on = reactive<Record<string, boolean>>(init.on);
const vals = reactive<Record<string, string>>(init.vals);

function toggle(key: string) {
  on[key] = !on[key];
}
function roll(it: IdentItem) {
  vals[it.key] = it.gen();
  on[it.key] = true;
}
function rollAll() {
  for (const it of IDENT_ITEMS) {
    if (on[it.key]) vals[it.key] = it.gen();
  }
}
function save() {
  emit('save', buildIdentState(on, vals));
}
</script>

<style scoped>
.ident-sw {
  position: relative;
  width: 42px;
  height: 24px;
  border-radius: 12px;
  border: none;
  background: rgba(128, 128, 128, 0.35);
  transition: background 0.2s;
}
.ident-sw.on {
  background: #4f8cff;
}
.ident-sw-knob {
  position: absolute;
  top: 3px;
  left: 3px;
  width: 18px;
  height: 18px;
  border-radius: 50%;
  background: #fff;
  transition: left 0.2s;
}
.ident-sw.on .ident-sw-knob {
  left: 21px;
}
.ident-input {
  flex: 1;
  font-family: monospace;
  font-size: 12px;
}
</style>
