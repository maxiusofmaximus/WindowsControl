import { useState, useEffect, useCallback, useRef } from 'react';
import { AxiosResponse, AxiosError, CancelTokenSource } from 'axios';

interface UseApiState<T> {
  data: T | null;
  loading: boolean;
  error: string | null;
  status: 'idle' | 'loading' | 'success' | 'error';
}

interface UseApiOptions {
  immediate?: boolean;
  onSuccess?: (data: any) => void;
  onError?: (error: string) => void;
  retryCount?: number;
  retryDelay?: number;
}

interface UseApiReturn<T> extends UseApiState<T> {
  execute: (...args: any[]) => Promise<T | null>;
  reset: () => void;
  cancel: () => void;
}

/**
 * Hook for handling API calls with loading, error, and data states
 * @param apiFunction - The API function to call
 * @param options - Configuration options
 * @returns Object with state and control functions
 */
function useApi<T = any>(
  apiFunction: (...args: any[]) => Promise<AxiosResponse<T>>,
  options: UseApiOptions = {}
): UseApiReturn<T> {
  const { immediate = false, onSuccess, onError, retryCount = 0, retryDelay = 1000 } = options;

  const [state, setState] = useState<UseApiState<T>>({
    data: null,
    loading: false,
    error: null,
    status: 'idle',
  });

  const cancelTokenRef = useRef<CancelTokenSource | null>(null);
  const retryTimeoutRef = useRef<NodeJS.Timeout | null>(null);
  const mountedRef = useRef(true);

  // Cleanup on unmount
  useEffect(() => {
    return () => {
      mountedRef.current = false;
      if (cancelTokenRef.current) {
        cancelTokenRef.current.cancel('Component unmounted');
      }
      if (retryTimeoutRef.current) {
        clearTimeout(retryTimeoutRef.current);
      }
    };
  }, []);

  const execute = useCallback(
    async (...args: any[]): Promise<T | null> => {
      if (!mountedRef.current) return null;

      // Cancel previous request
      if (cancelTokenRef.current) {
        cancelTokenRef.current.cancel('New request initiated');
      }

      // Create new cancel token
      const axios = require('axios');
      cancelTokenRef.current = axios.CancelToken.source();

      setState(prev => ({
        ...prev,
        loading: true,
        error: null,
        status: 'loading',
      }));

      let currentRetry = 0;

      const attemptRequest = async (): Promise<T | null> => {
        try {
          const response = await apiFunction(...args);

          if (!mountedRef.current) return null;

          const responseData = response.data;

          setState({
            data: responseData,
            loading: false,
            error: null,
            status: 'success',
          });

          if (onSuccess) {
            onSuccess(responseData);
          }

          return responseData;
        } catch (error) {
          if (!mountedRef.current) return null;

          const axios = require('axios');

          // Don't handle cancelled requests
          if (axios.isCancel(error)) {
            return null;
          }

          const errorMessage = getErrorMessage(error as AxiosError);

          // Retry logic
          if (currentRetry < retryCount) {
            currentRetry++;

            if (retryTimeoutRef.current) {
              clearTimeout(retryTimeoutRef.current);
            }

            return new Promise(resolve => {
              retryTimeoutRef.current = setTimeout(async () => {
                if (mountedRef.current) {
                  const result = await attemptRequest();
                  resolve(result);
                }
              }, retryDelay * currentRetry);
            });
          }

          setState({
            data: null,
            loading: false,
            error: errorMessage,
            status: 'error',
          });

          if (onError) {
            onError(errorMessage);
          }

          return null;
        }
      };

      return attemptRequest();
    },
    [apiFunction, onSuccess, onError, retryCount, retryDelay]
  );

  const reset = useCallback(() => {
    if (cancelTokenRef.current) {
      cancelTokenRef.current.cancel('Reset called');
    }

    if (retryTimeoutRef.current) {
      clearTimeout(retryTimeoutRef.current);
    }

    setState({
      data: null,
      loading: false,
      error: null,
      status: 'idle',
    });
  }, []);

  const cancel = useCallback(() => {
    if (cancelTokenRef.current) {
      cancelTokenRef.current.cancel('Request cancelled by user');
    }

    if (retryTimeoutRef.current) {
      clearTimeout(retryTimeoutRef.current);
    }

    setState(prev => ({
      ...prev,
      loading: false,
      status: prev.data ? 'success' : 'idle',
    }));
  }, []);

  // Execute immediately if requested
  useEffect(() => {
    if (immediate) {
      execute();
    }
  }, [immediate, execute]);

  return {
    ...state,
    execute,
    reset,
    cancel,
  };
}

/**
 * Hook for handling multiple API calls
 * @param apiCalls - Array of API functions
 * @param options - Configuration options
 * @returns Object with combined state and individual results
 */
function useMultipleApi<T = any>(
  apiCalls: Array<() => Promise<AxiosResponse<T>>>,
  options: UseApiOptions = {}
): {
  loading: boolean;
  error: string | null;
  results: Array<T | null>;
  execute: () => Promise<Array<T | null>>;
  reset: () => void;
} {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [results, setResults] = useState<Array<T | null>>([]);

  const execute = useCallback(async (): Promise<Array<T | null>> => {
    setLoading(true);
    setError(null);
    setResults([]);

    try {
      const promises = apiCalls.map(apiCall => apiCall());
      const responses = await Promise.allSettled(promises);

      const processedResults: Array<T | null> = [];
      let hasError = false;
      let errorMessage = '';

      responses.forEach((response, index) => {
        if (response.status === 'fulfilled') {
          processedResults[index] = response.value.data;
        } else {
          processedResults[index] = null;
          hasError = true;
          errorMessage = getErrorMessage(response.reason);
        }
      });

      setResults(processedResults);

      if (hasError) {
        setError(errorMessage);
      }

      return processedResults;
    } catch (error) {
      const errorMessage = getErrorMessage(error as AxiosError);
      setError(errorMessage);
      return [];
    } finally {
      setLoading(false);
    }
  }, [apiCalls]);

  const reset = useCallback(() => {
    setLoading(false);
    setError(null);
    setResults([]);
  }, []);

  return {
    loading,
    error,
    results,
    execute,
    reset,
  };
}

/**
 * Extract error message from various error types
 * @param error - The error object
 * @returns Formatted error message
 */
function getErrorMessage(error: AxiosError | Error | any): string {
  if (error?.response?.data?.message) {
    return error.response.data.message;
  }

  if (error?.response?.data?.error) {
    return error.response.data.error;
  }

  if (error?.message) {
    return error.message;
  }

  if (error?.response?.statusText) {
    return error.response.statusText;
  }

  return 'An unexpected error occurred';
}

export default useApi;
export { useMultipleApi, getErrorMessage };
export type { UseApiState, UseApiOptions, UseApiReturn };