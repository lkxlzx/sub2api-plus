import { ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useAppStore } from '@/stores/app'
import { adminAPI } from '@/api/admin'
import type { CodeArtsTokenInfo } from '@/api/admin/codearts'

export function useCodeArtsOAuth() {
  const appStore = useAppStore()
  const { t } = useI18n()

  const authUrl = ref('')
  const sessionId = ref('')
  const state = ref('')
  const loading = ref(false)
  const error = ref('')

  const resetState = () => {
    authUrl.value = ''
    sessionId.value = ''
    state.value = ''
    loading.value = false
    error.value = ''
  }

  const generateAuthUrl = async (proxyId?: number | null): Promise<boolean> => {
    loading.value = true
    authUrl.value = ''
    sessionId.value = ''
    state.value = ''
    error.value = ''

    try {
      const payload: Record<string, unknown> = {}
      if (proxyId) payload.proxy_id = proxyId
      const response = await adminAPI.codearts.generateAuthUrl(payload as any)
      authUrl.value = response.auth_url
      sessionId.value = response.session_id
      state.value = response.state
      return true
    } catch (err: any) {
      error.value =
        err.response?.data?.detail ||
        err.response?.data?.message ||
        err.message ||
        t('admin.accounts.oauth.codearts.failedToGenerateUrl')
      appStore.showError(error.value)
      return false
    } finally {
      loading.value = false
    }
  }

  const exchangeAuthCode = async (params: {
    code: string
    sessionId: string
    state: string
    proxyId?: number | null
  }): Promise<CodeArtsTokenInfo | null> => {
    const code = params.code?.trim()
    if (!code || !params.sessionId || !params.state) {
      error.value = t('admin.accounts.oauth.codearts.missingExchangeParams')
      return null
    }
    loading.value = true
    error.value = ''
    try {
      const payload: Record<string, unknown> = {
        session_id: params.sessionId,
        state: params.state,
        code
      }
      if (params.proxyId) payload.proxy_id = params.proxyId
      const tokenInfo = await adminAPI.codearts.exchangeCode(payload as any)
      if (!tokenInfo || tokenInfo.status === 'pending' || !tokenInfo.access_key) {
        error.value = t('admin.accounts.oauth.codearts.pendingAuthorization')
        return null
      }
      return tokenInfo
    } catch (err: any) {
      error.value =
        err.response?.data?.detail ||
        err.response?.data?.message ||
        err.message ||
        t('admin.accounts.oauth.codearts.failedToExchangeCode')
      appStore.showError(error.value)
      return null
    } finally {
      loading.value = false
    }
  }

  // 轮询登录票据：pending 返回 null；成功后返回完整凭据；静默失败避免每 3 秒弹错。
  const pollOAuth = async (
    sessionIdValue: string,
    stateValue: string,
    proxyId?: number | null,
    code?: string
  ): Promise<CodeArtsTokenInfo | null> => {
    if (!sessionIdValue || !stateValue) return null
    try {
      const payload: Record<string, unknown> = {
        session_id: sessionIdValue,
        state: stateValue
      }
      if (proxyId) payload.proxy_id = proxyId
      if (code?.trim()) payload.code = code.trim()
      const tokenInfo = await adminAPI.codearts.pollOAuth(payload as any)
      if (
        tokenInfo &&
        tokenInfo.status !== 'pending' &&
        tokenInfo.access_key &&
        tokenInfo.secret_key
      ) {
        return tokenInfo
      }
      return null
    } catch (err: any) {
      error.value =
        err.response?.data?.detail ||
        err.response?.data?.message ||
        err.message ||
        t('admin.accounts.oauth.codearts.failedToPoll')
      return null
    }
  }

  return {
    authUrl,
    sessionId,
    state,
    loading,
    error,
    resetState,
    generateAuthUrl,
    exchangeAuthCode,
    pollOAuth
  }
}
