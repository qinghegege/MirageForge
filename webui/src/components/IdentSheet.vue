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
        <div
          v-for="it in mountItems"
          :key="it.key"
          class="ident-row"
          :class="{ 'is-todo': !it.ready }"
          style="margin-bottom: 12px"
        >
          <div style="display: flex; align-items: center; gap: 10px">
            <span class="ident-row-label">{{ it.label }}</span>
            <span class="ident-row-hint">{{ it.hint }}</span>
            <span v-if="!it.ready" class="ident-tag-todo">待开发</span>
            <button
              class="ident-sw"
              :class="{ on: on[it.key] }"
              :disabled="!it.ready"
              @click="toggle(it.key)"
            >
              <span class="ident-sw-knob"></span>
            </button>
          </div>
          <div v-if="it.ready && on[it.key]" style="display: flex; gap: 8px; margin-top: 6px; align-items: center">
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
        <div
          v-for="it in hookItems"
          :key="it.key"
          class="ident-row"
          :class="{ 'is-todo': !it.ready }"
          style="margin-bottom: 12px"
        >
          <div style="display: flex; align-items: center; gap: 10px">
            <span class="ident-row-label">{{ it.label }}</span>
            <span class="ident-row-hint">{{ it.hint }}</span>
            <span v-if="!it.ready" class="ident-tag-todo">待开发</span>
            <button
              class="ident-sw"
              :class="{ on: on[it.key] }"
              :disabled="!it.ready"
              @click="toggle(it.key)"
            >
              <span class="ident-sw-knob"></span>
            </button>
          </div>
          <div v-if="it.ready && on[it.key]" style="display: flex; gap: 8px; margin-top: 6px; align-items: center">
            <input v-model="vals[it.key]" class="liquid-input ident-input" placeholder="留空 = 按种子派生" />
            <button class="btn-ovr-clear tactile-press" @click="roll(it)">↻</button>
          </div>
        </div>
      </div>

      <div
        style="display: flex; align-items: center; gap: 10px; margin-top: 12px; padding-top: 10px; border-top: 1px solid rgba(0,0,0,0.06)"
      >
        <div style="flex: 1 1 auto; min-width: 0">
          <div style="font-size: 13px; font-weight: 700">仅属性面（零驻留）</div>
          <div style="font-size: 10px; opacity: 0.55; line-height: 1.4; margin-top: 2px">
            只改 getprop；不安装任何进程内钩子，so 可完全卸载。代价：Build.getSerial 等 Java 调用仍返回真值
          </div>
        </div>
        <button class="ident-sw" :class="{ on: propOnly }" @click="propOnly = !propOnly">
          <span class="ident-sw-knob"></span>
        </button>
      </div>

      <div class="ovr-actions" style="margin-top: 10px">
        <button class="btn-ovr-clear tactile-press" @click="rollAll">全部随机</button>
        <button class="btn-ovr-save tactile-press" @click="save">保存</button>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, reactive, ref } from 'vue';
import { X } from 'lucide-vue-next';
import {
  IDENT_ITEMS,
  IDENT_MOUNT_ITEMS,
  IDENT_HOOK_ITEMS,
  parseIdentState,
  buildIdentState,
  type IdentItem,
} from '../store/identItems';

const props = defineProps<{ enabledText: string; customText: string; brand?: string; propOnly?: boolean }>();
// 生成值需要贴合机型厂商特征：OPPO 不该出现三星风格序列号
const brand = computed(() => props.brand || '');
const propOnly = ref(Boolean(props.propOnly));
const emit = defineEmits<{
  (e: 'close'): void;
  (e: 'save', payload: { enabled: string; custom: string; javaHook: boolean; propOnly: boolean }): void;
}>();

const mountItems = IDENT_MOUNT_ITEMS;
const hookItems = IDENT_HOOK_ITEMS;

const init = parseIdentState(props.enabledText, props.customText);
const on = reactive<Record<string, boolean>>(init.on);
const vals = reactive<Record<string, string>>(init.vals);

function toggle(key: string) {
  const item = IDENT_ITEMS.find((i) => i.key === key);
  if (!item || !item.ready) return;
  on[key] = !on[key];
}
function roll(it: IdentItem) {
  vals[it.key] = it.gen();
  on[it.key] = true;
}
function rollAll() {
  for (const it of IDENT_ITEMS) {
    if (it.ready && on[it.key]) vals[it.key] = it.gen(brand.value);
  }
}
function save() {
  emit('save', buildIdentState(on, vals, propOnly.value));
}
</script>

<style scoped>
/* 与主编辑页弹层保持同一套视觉（scoped 样式不跨组件继承，必须自带） */
.mode-sheet-backdrop {
  position: fixed;
  inset: 0;
  z-index: 210;
  background: rgba(6, 9, 19, 0.56);
  backdrop-filter: blur(8px);
  -webkit-backdrop-filter: blur(8px);
  display: flex;
  align-items: flex-end;
  justify-content: center;
  padding: 16px 14px calc(var(--inset-bottom, 16px) + 16px);
}
.mode-sheet {
  width: 100%;
  max-width: 460px;
  max-height: 82vh;
  padding: 16px;
  border-radius: 26px;
  display: flex;
  flex-direction: column;
  gap: 13px;
  overflow: hidden;
}
.sheet-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
}
.sheet-head h3 {
  font-size: 15px;
  font-weight: 800;
}
.sheet-head p {
  font-size: 11px;
  color: var(--text-secondary, #8a8f98);
  margin-top: 3px;
  line-height: 1.45;
}
.sheet-close {
  width: 30px;
  height: 30px;
  border-radius: 10px;
  background: var(--subcard-bg, rgba(128, 128, 128, 0.14));
  border: 1px solid var(--glass-border, rgba(128, 128, 128, 0.22));
  color: var(--text-secondary, #8a8f98);
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}
.ovr-actions {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}
.btn-ovr-clear {
  padding: 8px 13px;
  border-radius: 11px;
  font-size: 12px;
  font-weight: 700;
  background: var(--subcard-bg, rgba(128, 128, 128, 0.14));
  border: 1px solid var(--glass-border, rgba(128, 128, 128, 0.22));
  color: var(--text-secondary, #8a8f98);
}
.btn-ovr-save {
  padding: 8px 15px;
  border-radius: 11px;
  font-size: 12px;
  font-weight: 700;
  color: #fff;
  background: linear-gradient(135deg, var(--accent-primary, #4f8cff), var(--accent-secondary, #7a5cff));
  border: 1px solid rgba(255, 255, 255, 0.24);
}
.ident-row.is-todo {
  opacity: 0.45;
  cursor: not-allowed;
}
.ident-tag-todo {
  flex: 0 0 auto;
  font-size: 10px;
  font-weight: 700;
  line-height: 1;
  padding: 3px 7px;
  border-radius: 999px;
  border: 1px solid rgba(196, 124, 18, 0.55);
  color: #b4761a;
  background: rgba(255, 170, 60, 0.12);
  white-space: nowrap;
}
.ident-sw:disabled {
  cursor: not-allowed;
}
.ident-sw {
  position: relative;
  flex-shrink: 0;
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
  min-width: 0;
  padding: 9px 11px;
  border-radius: 11px;
  font-family: ui-monospace, monospace;
  font-size: 12px;
  background: var(--subcard-bg, rgba(128, 128, 128, 0.14));
  border: 1px solid var(--glass-border, rgba(128, 128, 128, 0.22));
  color: inherit;
  outline: none;
}
.ident-row-label {
  flex: 1;
  min-width: 0;
  font-size: 13px;
  font-weight: 600;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.ident-row-hint {
  flex-shrink: 0;
  font-size: 10px;
  opacity: 0.5;
  max-width: 42%;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
</style>
