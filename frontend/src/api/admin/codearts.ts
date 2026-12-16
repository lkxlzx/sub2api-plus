/**
 * Admin CodeArts (Huawei Cloud CodeArts Agent) OAuth API endpoints.
 */

import { apiClient } from '../client'

export interface CodeArtsAuthUrlRequest {
  proxy_id?: number
}

export interface CodeArtsAuthUrlResponse {
  auth_url: string
  session_id: string
  state: string
}

export interface CodeArtsOAuthRequest {
  session_id: string
  state: string
  code?: string
  proxy_id?: number
}

export interface CodeArtsTokenInfo {
  status?: 'success' | 'pending' | string
  access_key?: string
  secret_key?: string
  security_token?: string
  expires_at?: string
  refresh_token?: string
  refresh_expires_at?: number
  user_id?: string
  user_name?: string
  domain_id?: string
  code_verifier?: string
  client_id?: string
  dpop_private_key?: Record<string, string>
  [key: string]: unknown
}

export async function generateAuthUrl(
  payload: CodeArtsAuthUrlRequest
): Promise<CodeArtsAuthUrlResponse> {
  const { data } = await apiClient.post<CodeArtsAuthUrlResponse>(
    '/admin/codearts/oauth/auth-url',
    payload
  )
  return data
}

export async function exchangeCode(payload: CodeArtsOAuthRequest): Promise<CodeArtsTokenInfo> {
  const { data } = await apiClient.post<CodeArtsTokenInfo>(
    '/admin/codearts/oauth/exchange-code',
    payload
  )
  return data
}

export async function pollOAuth(payload: CodeArtsOAuthRequest): Promise<CodeArtsTokenInfo> {
  const { data } = await apiClient.post<CodeArtsTokenInfo>('/admin/codearts/oauth/poll', payload)
  return data
}

export interface CodeArtsPreviewModelsRequest {
  access_key: string
  secret_key: string
  security_token?: string
  domain_id?: string
  proxy_id?: number
}

export interface CodeArtsPreviewModelsResponse {
  models: string[]
}

/**
 * 用尚未落库的凭据实时拉取上游真实模型目录。
 * 建号弹窗用它填充 model_mapping 白名单，确保模型 ID 恒为上游真实存在的 ID。
 */
export async function previewModels(
  payload: CodeArtsPreviewModelsRequest
): Promise<CodeArtsPreviewModelsResponse> {
  const { data } = await apiClient.post<CodeArtsPreviewModelsResponse>(
    '/admin/codearts/oauth/preview-models',
    payload
  )
  return data
}

export default { generateAuthUrl, exchangeCode, pollOAuth, previewModels }
