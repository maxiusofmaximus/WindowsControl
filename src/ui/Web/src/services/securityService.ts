import { AxiosResponse } from 'axios';
import { apiService } from './api';
import { API_ENDPOINTS, ScanType } from '../constants';
import {
  Threat,
  ScanResult,
  ScanProgress,
  SystemHealth,
  ProtectionModule,
  QuarantineItem,
  ThreatAction,
} from '../types';

export interface StartScanRequest {
  type: ScanType;
  paths?: string[];
  deepScan?: boolean;
  excludeExtensions?: string[];
  maxFileSize?: number;
}

export interface ThreatActionRequest {
  threatId: string;
  action: ThreatAction;
}

export interface QuarantineActionRequest {
  itemId: string;
  action: 'restore' | 'delete';
}

export interface UpdateProtectionRequest {
  moduleId: string;
  enabled: boolean;
  settings?: Record<string, any>;
}

class SecurityService {
  /**
   * Get system health status
   */
  async getSystemHealth(): Promise<SystemHealth> {
    try {
      const response: AxiosResponse<SystemHealth> = await apiService.get(
        API_ENDPOINTS.SECURITY.SYSTEM_HEALTH
      );
      return response.data;
    } catch (error) {
      throw this.handleSecurityError(error);
    }
  }

  /**
   * Get all detected threats
   */
  async getThreats(
    page = 1,
    limit = 50,
    filter?: string
  ): Promise<{
    threats: Threat[];
    total: number;
    page: number;
    totalPages: number;
  }> {
    try {
      const params = new URLSearchParams({
        page: page.toString(),
        limit: limit.toString(),
      });

      if (filter) {
        params.append('filter', filter);
      }

      const response = await apiService.get(
        `${API_ENDPOINTS.SECURITY.THREATS}?${params.toString()}`
      );
      return response.data;
    } catch (error) {
      throw this.handleSecurityError(error);
    }
  }

  /**
   * Get threat details by ID
   */
  async getThreatById(threatId: string): Promise<Threat> {
    try {
      const response: AxiosResponse<Threat> = await apiService.get(
        `${API_ENDPOINTS.SECURITY.THREATS}/${threatId}`
      );
      return response.data;
    } catch (error) {
      throw this.handleSecurityError(error);
    }
  }

  /**
   * Perform action on threat
   */
  async handleThreat(data: ThreatActionRequest): Promise<void> {
    try {
      await apiService.post(`${API_ENDPOINTS.SECURITY.THREATS}/${data.threatId}/action`, {
        action: data.action,
      });
    } catch (error) {
      throw this.handleSecurityError(error);
    }
  }

  /**
   * Start security scan
   */
  async startScan(scanData: StartScanRequest): Promise<{ scanId: string }> {
    try {
      const response = await apiService.post(API_ENDPOINTS.SECURITY.SCAN_START, scanData);
      return response.data;
    } catch (error) {
      throw this.handleSecurityError(error);
    }
  }

  /**
   * Stop running scan
   */
  async stopScan(scanId: string): Promise<void> {
    try {
      await apiService.post(`${API_ENDPOINTS.SECURITY.SCAN_STOP}/${scanId}`);
    } catch (error) {
      throw this.handleSecurityError(error);
    }
  }

  /**
   * Get scan progress
   */
  async getScanProgress(scanId: string): Promise<ScanProgress> {
    try {
      const response: AxiosResponse<ScanProgress> = await apiService.get(
        `${API_ENDPOINTS.SECURITY.SCAN_PROGRESS}/${scanId}`
      );
      return response.data;
    } catch (error) {
      throw this.handleSecurityError(error);
    }
  }

  /**
   * Get scan results
   */
  async getScanResults(scanId: string): Promise<ScanResult> {
    try {
      const response: AxiosResponse<ScanResult> = await apiService.get(
        `${API_ENDPOINTS.SECURITY.SCAN_RESULTS}/${scanId}`
      );
      return response.data;
    } catch (error) {
      throw this.handleSecurityError(error);
    }
  }

  /**
   * Get scan history
   */
  async getScanHistory(
    page = 1,
    limit = 20
  ): Promise<{
    scans: ScanResult[];
    total: number;
    page: number;
    totalPages: number;
  }> {
    try {
      const params = new URLSearchParams({
        page: page.toString(),
        limit: limit.toString(),
      });

      const response = await apiService.get(
        `${API_ENDPOINTS.SECURITY.SCAN_HISTORY}?${params.toString()}`
      );
      return response.data;
    } catch (error) {
      throw this.handleSecurityError(error);
    }
  }

  /**
   * Get quarantine items
   */
  async getQuarantineItems(
    page = 1,
    limit = 50
  ): Promise<{
    items: QuarantineItem[];
    total: number;
    page: number;
    totalPages: number;
  }> {
    try {
      const params = new URLSearchParams({
        page: page.toString(),
        limit: limit.toString(),
      });

      const response = await apiService.get(
        `${API_ENDPOINTS.SECURITY.QUARANTINE}?${params.toString()}`
      );
      return response.data;
    } catch (error) {
      throw this.handleSecurityError(error);
    }
  }

  /**
   * Perform action on quarantine item
   */
  async handleQuarantineItem(data: QuarantineActionRequest): Promise<void> {
    try {
      await apiService.post(`${API_ENDPOINTS.SECURITY.QUARANTINE}/${data.itemId}/action`, {
        action: data.action,
      });
    } catch (error) {
      throw this.handleSecurityError(error);
    }
  }

  /**
   * Clear all quarantine items
   */
  async clearQuarantine(): Promise<void> {
    try {
      await apiService.delete(API_ENDPOINTS.SECURITY.QUARANTINE);
    } catch (error) {
      throw this.handleSecurityError(error);
    }
  }

  /**
   * Get protection modules status
   */
  async getProtectionModules(): Promise<ProtectionModule[]> {
    try {
      const response: AxiosResponse<ProtectionModule[]> = await apiService.get(
        API_ENDPOINTS.SECURITY.PROTECTION_MODULES
      );
      return response.data;
    } catch (error) {
      throw this.handleSecurityError(error);
    }
  }

  /**
   * Update protection module
   */
  async updateProtectionModule(data: UpdateProtectionRequest): Promise<ProtectionModule> {
    try {
      const response: AxiosResponse<ProtectionModule> = await apiService.put(
        `${API_ENDPOINTS.SECURITY.PROTECTION_MODULES}/${data.moduleId}`,
        { enabled: data.enabled, settings: data.settings }
      );
      return response.data;
    } catch (error) {
      throw this.handleSecurityError(error);
    }
  }

  /**
   * Get security statistics
   */
  async getSecurityStats(period = '7d'): Promise<{
    threatsDetected: number;
    threatsBlocked: number;
    scansCompleted: number;
    quarantineItems: number;
    lastScanDate: string;
    protectionStatus: 'active' | 'inactive' | 'partial';
  }> {
    try {
      const response = await apiService.get(`${API_ENDPOINTS.SECURITY.STATS}?period=${period}`);
      return response.data;
    } catch (error) {
      throw this.handleSecurityError(error);
    }
  }

  /**
   * Update virus definitions
   */
  async updateDefinitions(): Promise<{ success: boolean; version: string; lastUpdate: string }> {
    try {
      const response = await apiService.post(API_ENDPOINTS.SECURITY.UPDATE_DEFINITIONS);
      return response.data;
    } catch (error) {
      throw this.handleSecurityError(error);
    }
  }

  /**
   * Get definition update status
   */
  async getDefinitionStatus(): Promise<{
    version: string;
    lastUpdate: string;
    updateAvailable: boolean;
    autoUpdate: boolean;
  }> {
    try {
      const response = await apiService.get(API_ENDPOINTS.SECURITY.DEFINITION_STATUS);
      return response.data;
    } catch (error) {
      throw this.handleSecurityError(error);
    }
  }

  /**
   * Export security report
   */
  async exportReport(format: 'pdf' | 'csv' | 'json', period = '30d'): Promise<void> {
    try {
      const params = new URLSearchParams({
        format,
        period,
      });

      await apiService.download(
        `${API_ENDPOINTS.SECURITY.EXPORT_REPORT}?${params.toString()}`,
        `security-report-${period}.${format}`
      );
    } catch (error) {
      throw this.handleSecurityError(error);
    }
  }

  /**
   * Handle security service errors
   */
  private handleSecurityError(error: any): Error {
    if (error?.response?.data?.message) {
      return new Error(error.response.data.message);
    }

    if (error?.response?.data?.error) {
      return new Error(error.response.data.error);
    }

    if (error?.message) {
      return new Error(error.message);
    }

    return new Error('Security operation failed');
  }
}

// Export singleton instance
export const securityService = new SecurityService();
export default securityService;