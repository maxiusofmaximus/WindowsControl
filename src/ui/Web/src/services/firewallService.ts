import { AxiosResponse } from 'axios';
import { apiService } from './api';
import { API_ENDPOINTS } from '../constants';
import {
  FirewallRule,
  FirewallProfile,
  NetworkActivity,
  FirewallStatus,
  FirewallDirection,
  FirewallAction,
} from '../types';

export interface CreateFirewallRuleRequest {
  name: string;
  description?: string;
  direction: FirewallDirection;
  action: FirewallAction;
  protocol: 'TCP' | 'UDP' | 'ICMP' | 'ANY';
  localPorts?: string;
  remotePorts?: string;
  localAddresses?: string[];
  remoteAddresses?: string[];
  enabled: boolean;
  priority?: number;
}

export interface UpdateFirewallRuleRequest extends Partial<CreateFirewallRuleRequest> {
  id: string;
}

export interface FirewallProfileRequest {
  name: string;
  description?: string;
  defaultInboundAction: FirewallAction;
  defaultOutboundAction: FirewallAction;
  logBlocked: boolean;
  logAllowed: boolean;
  notifyOnBlock: boolean;
}

class FirewallService {
  /**
   * Get firewall status
   */
  async getFirewallStatus(): Promise<FirewallStatus> {
    try {
      const response: AxiosResponse<FirewallStatus> = await apiService.get(
        API_ENDPOINTS.FIREWALL.STATUS
      );
      return response.data;
    } catch (error) {
      throw this.handleFirewallError(error);
    }
  }

  /**
   * Enable/disable firewall
   */
  async setFirewallEnabled(enabled: boolean): Promise<FirewallStatus> {
    try {
      const response: AxiosResponse<FirewallStatus> = await apiService.post(
        API_ENDPOINTS.FIREWALL.TOGGLE,
        { enabled }
      );
      return response.data;
    } catch (error) {
      throw this.handleFirewallError(error);
    }
  }

  /**
   * Get all firewall rules
   */
  async getFirewallRules(
    page = 1,
    limit = 50,
    filter?: string
  ): Promise<{
    rules: FirewallRule[];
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

      const response = await apiService.get(`${API_ENDPOINTS.FIREWALL.RULES}?${params.toString()}`);
      return response.data;
    } catch (error) {
      throw this.handleFirewallError(error);
    }
  }

  /**
   * Get firewall rule by ID
   */
  async getFirewallRule(ruleId: string): Promise<FirewallRule> {
    try {
      const response: AxiosResponse<FirewallRule> = await apiService.get(
        `${API_ENDPOINTS.FIREWALL.RULES}/${ruleId}`
      );
      return response.data;
    } catch (error) {
      throw this.handleFirewallError(error);
    }
  }

  /**
   * Create new firewall rule
   */
  async createFirewallRule(ruleData: CreateFirewallRuleRequest): Promise<FirewallRule> {
    try {
      const response: AxiosResponse<FirewallRule> = await apiService.post(
        API_ENDPOINTS.FIREWALL.RULES,
        ruleData
      );
      return response.data;
    } catch (error) {
      throw this.handleFirewallError(error);
    }
  }

  /**
   * Update firewall rule
   */
  async updateFirewallRule(ruleData: UpdateFirewallRuleRequest): Promise<FirewallRule> {
    try {
      const { id, ...updateData } = ruleData;
      const response: AxiosResponse<FirewallRule> = await apiService.put(
        `${API_ENDPOINTS.FIREWALL.RULES}/${id}`,
        updateData
      );
      return response.data;
    } catch (error) {
      throw this.handleFirewallError(error);
    }
  }

  /**
   * Delete firewall rule
   */
  async deleteFirewallRule(ruleId: string): Promise<void> {
    try {
      await apiService.delete(`${API_ENDPOINTS.FIREWALL.RULES}/${ruleId}`);
    } catch (error) {
      throw this.handleFirewallError(error);
    }
  }

  /**
   * Enable/disable firewall rule
   */
  async toggleFirewallRule(ruleId: string, enabled: boolean): Promise<FirewallRule> {
    try {
      const response: AxiosResponse<FirewallRule> = await apiService.patch(
        `${API_ENDPOINTS.FIREWALL.RULES}/${ruleId}`,
        { enabled }
      );
      return response.data;
    } catch (error) {
      throw this.handleFirewallError(error);
    }
  }

  /**
   * Get firewall profiles
   */
  async getFirewallProfiles(): Promise<FirewallProfile[]> {
    try {
      const response: AxiosResponse<FirewallProfile[]> = await apiService.get(
        API_ENDPOINTS.FIREWALL.PROFILES
      );
      return response.data;
    } catch (error) {
      throw this.handleFirewallError(error);
    }
  }

  /**
   * Get active firewall profile
   */
  async getActiveProfile(): Promise<FirewallProfile> {
    try {
      const response: AxiosResponse<FirewallProfile> = await apiService.get(
        `${API_ENDPOINTS.FIREWALL.PROFILES}/active`
      );
      return response.data;
    } catch (error) {
      throw this.handleFirewallError(error);
    }
  }

  /**
   * Set active firewall profile
   */
  async setActiveProfile(profileId: string): Promise<FirewallProfile> {
    try {
      const response: AxiosResponse<FirewallProfile> = await apiService.post(
        `${API_ENDPOINTS.FIREWALL.PROFILES}/${profileId}/activate`
      );
      return response.data;
    } catch (error) {
      throw this.handleFirewallError(error);
    }
  }

  /**
   * Create firewall profile
   */
  async createFirewallProfile(profileData: FirewallProfileRequest): Promise<FirewallProfile> {
    try {
      const response: AxiosResponse<FirewallProfile> = await apiService.post(
        API_ENDPOINTS.FIREWALL.PROFILES,
        profileData
      );
      return response.data;
    } catch (error) {
      throw this.handleFirewallError(error);
    }
  }

  /**
   * Update firewall profile
   */
  async updateFirewallProfile(
    profileId: string,
    profileData: Partial<FirewallProfileRequest>
  ): Promise<FirewallProfile> {
    try {
      const response: AxiosResponse<FirewallProfile> = await apiService.put(
        `${API_ENDPOINTS.FIREWALL.PROFILES}/${profileId}`,
        profileData
      );
      return response.data;
    } catch (error) {
      throw this.handleFirewallError(error);
    }
  }

  /**
   * Delete firewall profile
   */
  async deleteFirewallProfile(profileId: string): Promise<void> {
    try {
      await apiService.delete(`${API_ENDPOINTS.FIREWALL.PROFILES}/${profileId}`);
    } catch (error) {
      throw this.handleFirewallError(error);
    }
  }

  /**
   * Get network activity
   */
  async getNetworkActivity(
    page = 1,
    limit = 100,
    timeRange = '1h'
  ): Promise<{
    activities: NetworkActivity[];
    total: number;
    page: number;
    totalPages: number;
  }> {
    try {
      const params = new URLSearchParams({
        page: page.toString(),
        limit: limit.toString(),
        timeRange,
      });

      const response = await apiService.get(
        `${API_ENDPOINTS.FIREWALL.ACTIVITY}?${params.toString()}`
      );
      return response.data;
    } catch (error) {
      throw this.handleFirewallError(error);
    }
  }

  /**
   * Get blocked connections
   */
  async getBlockedConnections(
    page = 1,
    limit = 50,
    timeRange = '24h'
  ): Promise<{
    connections: NetworkActivity[];
    total: number;
    page: number;
    totalPages: number;
  }> {
    try {
      const params = new URLSearchParams({
        page: page.toString(),
        limit: limit.toString(),
        timeRange,
      });

      const response = await apiService.get(
        `${API_ENDPOINTS.FIREWALL.BLOCKED}?${params.toString()}`
      );
      return response.data;
    } catch (error) {
      throw this.handleFirewallError(error);
    }
  }

  /**
   * Get firewall statistics
   */
  async getFirewallStats(period = '24h'): Promise<{
    totalConnections: number;
    blockedConnections: number;
    allowedConnections: number;
    activeRules: number;
    topBlockedIPs: Array<{ ip: string; count: number }>;
    topBlockedPorts: Array<{ port: number; count: number }>;
    trafficByProtocol: Array<{ protocol: string; count: number }>;
  }> {
    try {
      const response = await apiService.get(`${API_ENDPOINTS.FIREWALL.STATS}?period=${period}`);
      return response.data;
    } catch (error) {
      throw this.handleFirewallError(error);
    }
  }

  /**
   * Reset firewall to default settings
   */
  async resetToDefaults(): Promise<void> {
    try {
      await apiService.post(`${API_ENDPOINTS.FIREWALL.RESET}`);
    } catch (error) {
      throw this.handleFirewallError(error);
    }
  }

  /**
   * Export firewall configuration
   */
  async exportConfiguration(format: 'json' | 'xml' = 'json'): Promise<void> {
    try {
      await apiService.download(
        `${API_ENDPOINTS.FIREWALL.EXPORT}?format=${format}`,
        `firewall-config.${format}`
      );
    } catch (error) {
      throw this.handleFirewallError(error);
    }
  }

  /**
   * Import firewall configuration
   */
  async importConfiguration(file: File): Promise<{ imported: number; errors: string[] }> {
    try {
      const response = await apiService.upload(API_ENDPOINTS.FIREWALL.IMPORT, file);
      return response.data;
    } catch (error) {
      throw this.handleFirewallError(error);
    }
  }

  /**
   * Test firewall rule
   */
  async testRule(ruleData: CreateFirewallRuleRequest): Promise<{
    valid: boolean;
    conflicts: string[];
    warnings: string[];
  }> {
    try {
      const response = await apiService.post(`${API_ENDPOINTS.FIREWALL.TEST_RULE}`, ruleData);
      return response.data;
    } catch (error) {
      throw this.handleFirewallError(error);
    }
  }

  /**
   * Handle firewall service errors
   */
  private handleFirewallError(error: any): Error {
    if (error?.response?.data?.message) {
      return new Error(error.response.data.message);
    }

    if (error?.response?.data?.error) {
      return new Error(error.response.data.error);
    }

    if (error?.message) {
      return new Error(error.message);
    }

    return new Error('Firewall operation failed');
  }
}

// Export singleton instance
export const firewallService = new FirewallService();
export default firewallService;