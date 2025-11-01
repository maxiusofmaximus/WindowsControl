import { AxiosResponse } from 'axios';
import { apiService, setAuthToken, removeAuthToken } from './api';
import { API_ENDPOINTS, STORAGE_KEYS } from '../constants';
import { User, LoginCredentials, RegisterData, AuthResponse } from '../types';

export interface LoginRequest {
  email: string;
  password: string;
  rememberMe?: boolean;
}

export interface RegisterRequest {
  email: string;
  password: string;
  confirmPassword: string;
  firstName: string;
  lastName: string;
}

export interface ChangePasswordRequest {
  currentPassword: string;
  newPassword: string;
  confirmPassword: string;
}

export interface ForgotPasswordRequest {
  email: string;
}

export interface ResetPasswordRequest {
  token: string;
  password: string;
  confirmPassword: string;
}

class AuthService {
  /**
   * Login user with email and password
   */
  async login(credentials: LoginRequest): Promise<AuthResponse> {
    try {
      const response: AxiosResponse<AuthResponse> = await apiService.post(
        API_ENDPOINTS.AUTH.LOGIN,
        credentials
      );

      const { token, user, refreshToken } = response.data;

      // Store authentication data
      setAuthToken(token);
      localStorage.setItem(STORAGE_KEYS.USER_DATA, JSON.stringify(user));

      if (refreshToken) {
        localStorage.setItem(STORAGE_KEYS.REFRESH_TOKEN, refreshToken);
      }

      if (credentials.rememberMe) {
        localStorage.setItem(STORAGE_KEYS.REMEMBER_ME, 'true');
      }

      return response.data;
    } catch (error) {
      throw this.handleAuthError(error);
    }
  }

  /**
   * Register new user
   */
  async register(userData: RegisterRequest): Promise<AuthResponse> {
    try {
      const response: AxiosResponse<AuthResponse> = await apiService.post(
        API_ENDPOINTS.AUTH.REGISTER,
        userData
      );

      const { token, user, refreshToken } = response.data;

      // Store authentication data
      setAuthToken(token);
      localStorage.setItem(STORAGE_KEYS.USER_DATA, JSON.stringify(user));

      if (refreshToken) {
        localStorage.setItem(STORAGE_KEYS.REFRESH_TOKEN, refreshToken);
      }

      return response.data;
    } catch (error) {
      throw this.handleAuthError(error);
    }
  }

  /**
   * Logout user
   */
  async logout(): Promise<void> {
    try {
      await apiService.post(API_ENDPOINTS.AUTH.LOGOUT);
    } catch (error) {
      console.warn('Logout request failed:', error);
    } finally {
      // Clear local storage regardless of API response
      removeAuthToken();
      localStorage.removeItem(STORAGE_KEYS.REFRESH_TOKEN);
      localStorage.removeItem(STORAGE_KEYS.REMEMBER_ME);
      localStorage.removeItem(STORAGE_KEYS.USER_PREFERENCES);
    }
  }

  /**
   * Refresh authentication token
   */
  async refreshToken(): Promise<AuthResponse> {
    try {
      const refreshToken = localStorage.getItem(STORAGE_KEYS.REFRESH_TOKEN);

      if (!refreshToken) {
        throw new Error('No refresh token available');
      }

      const response: AxiosResponse<AuthResponse> = await apiService.post(
        API_ENDPOINTS.AUTH.REFRESH,
        { refreshToken }
      );

      const { token, user, refreshToken: newRefreshToken } = response.data;

      // Update stored tokens
      setAuthToken(token);
      localStorage.setItem(STORAGE_KEYS.USER_DATA, JSON.stringify(user));

      if (newRefreshToken) {
        localStorage.setItem(STORAGE_KEYS.REFRESH_TOKEN, newRefreshToken);
      }

      return response.data;
    } catch (error) {
      // If refresh fails, logout user
      this.logout();
      throw this.handleAuthError(error);
    }
  }

  /**
   * Get current user profile
   */
  async getCurrentUser(): Promise<User> {
    try {
      const response: AxiosResponse<User> = await apiService.get(API_ENDPOINTS.AUTH.PROFILE);

      // Update stored user data
      localStorage.setItem(STORAGE_KEYS.USER_DATA, JSON.stringify(response.data));

      return response.data;
    } catch (error) {
      throw this.handleAuthError(error);
    }
  }

  /**
   * Update user profile
   */
  async updateProfile(userData: Partial<User>): Promise<User> {
    try {
      const response: AxiosResponse<User> = await apiService.put(
        API_ENDPOINTS.AUTH.PROFILE,
        userData
      );

      // Update stored user data
      localStorage.setItem(STORAGE_KEYS.USER_DATA, JSON.stringify(response.data));

      return response.data;
    } catch (error) {
      throw this.handleAuthError(error);
    }
  }

  /**
   * Change user password
   */
  async changePassword(passwordData: ChangePasswordRequest): Promise<void> {
    try {
      await apiService.post(API_ENDPOINTS.AUTH.CHANGE_PASSWORD, passwordData);
    } catch (error) {
      throw this.handleAuthError(error);
    }
  }

  /**
   * Request password reset
   */
  async forgotPassword(data: ForgotPasswordRequest): Promise<void> {
    try {
      await apiService.post(API_ENDPOINTS.AUTH.FORGOT_PASSWORD, data);
    } catch (error) {
      throw this.handleAuthError(error);
    }
  }

  /**
   * Reset password with token
   */
  async resetPassword(data: ResetPasswordRequest): Promise<void> {
    try {
      await apiService.post(API_ENDPOINTS.AUTH.RESET_PASSWORD, data);
    } catch (error) {
      throw this.handleAuthError(error);
    }
  }

  /**
   * Verify email with token
   */
  async verifyEmail(token: string): Promise<void> {
    try {
      await apiService.post(API_ENDPOINTS.AUTH.VERIFY_EMAIL, { token });
    } catch (error) {
      throw this.handleAuthError(error);
    }
  }

  /**
   * Resend email verification
   */
  async resendVerification(): Promise<void> {
    try {
      await apiService.post(API_ENDPOINTS.AUTH.RESEND_VERIFICATION);
    } catch (error) {
      throw this.handleAuthError(error);
    }
  }

  /**
   * Check if user is authenticated
   */
  isAuthenticated(): boolean {
    const token = localStorage.getItem(STORAGE_KEYS.AUTH_TOKEN);
    const userData = localStorage.getItem(STORAGE_KEYS.USER_DATA);
    return !!(token && userData);
  }

  /**
   * Get stored user data
   */
  getStoredUser(): User | null {
    try {
      const userData = localStorage.getItem(STORAGE_KEYS.USER_DATA);
      return userData ? JSON.parse(userData) : null;
    } catch (error) {
      console.error('Error parsing stored user data:', error);
      return null;
    }
  }

  /**
   * Check if remember me is enabled
   */
  isRememberMeEnabled(): boolean {
    return localStorage.getItem(STORAGE_KEYS.REMEMBER_ME) === 'true';
  }

  /**
   * Handle authentication errors
   */
  private handleAuthError(error: any): Error {
    if (error?.response?.data?.message) {
      return new Error(error.response.data.message);
    }

    if (error?.response?.data?.error) {
      return new Error(error.response.data.error);
    }

    if (error?.message) {
      return new Error(error.message);
    }

    return new Error('Authentication failed');
  }
}

// Export singleton instance
export const authService = new AuthService();
export default authService;