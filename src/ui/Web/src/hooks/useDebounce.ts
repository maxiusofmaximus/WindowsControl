import { useState, useEffect, useRef, useCallback } from 'react';

/**
 * Hook that debounces a value
 * @param value - The value to debounce
 * @param delay - The delay in milliseconds
 * @returns The debounced value
 */
function useDebounce<T>(value: T, delay: number): T {
  const [debouncedValue, setDebouncedValue] = useState<T>(value);

  useEffect(() => {
    const handler = setTimeout(() => {
      setDebouncedValue(value);
    }, delay);

    return () => {
      clearTimeout(handler);
    };
  }, [value, delay]);

  return debouncedValue;
}

/**
 * Hook that debounces a callback function
 * @param callback - The function to debounce
 * @param delay - The delay in milliseconds
 * @param deps - Dependencies array for the callback
 * @returns The debounced callback function
 */
function useDebouncedCallback<T extends (...args: any[]) => any>(
  callback: T,
  delay: number,
  deps: React.DependencyList = []
): T {
  const timeoutRef = useRef<NodeJS.Timeout>();

  const debouncedCallback = useCallback(
    (...args: Parameters<T>) => {
      if (timeoutRef.current) {
        clearTimeout(timeoutRef.current);
      }

      timeoutRef.current = setTimeout(() => {
        callback(...args);
      }, delay);
    },
    [callback, delay, ...deps]
  ) as T;

  // Cleanup timeout on unmount
  useEffect(() => {
    return () => {
      if (timeoutRef.current) {
        clearTimeout(timeoutRef.current);
      }
    };
  }, []);

  return debouncedCallback;
}

/**
 * Hook that provides immediate and debounced versions of a value
 * @param value - The value to track
 * @param delay - The delay in milliseconds for the debounced value
 * @returns Object with immediate and debounced values
 */
function useImmediateDebounce<T>(value: T, delay: number): { immediate: T; debounced: T } {
  const [immediate, setImmediate] = useState<T>(value);
  const debouncedValue = useDebounce(value, delay);

  useEffect(() => {
    setImmediate(value);
  }, [value]);

  return {
    immediate,
    debounced: debouncedValue,
  };
}

/**
 * Hook that debounces a search query with loading state
 * @param query - The search query
 * @param delay - The delay in milliseconds
 * @returns Object with debounced query and loading state
 */
function useDebouncedSearch(
  query: string,
  delay: number = 300
): { debouncedQuery: string; isSearching: boolean } {
  const [debouncedQuery, setDebouncedQuery] = useState(query);
  const [isSearching, setIsSearching] = useState(false);

  useEffect(() => {
    if (query !== debouncedQuery) {
      setIsSearching(true);
    }

    const handler = setTimeout(() => {
      setDebouncedQuery(query);
      setIsSearching(false);
    }, delay);

    return () => {
      clearTimeout(handler);
    };
  }, [query, delay, debouncedQuery]);

  return { debouncedQuery, isSearching };
}

export default useDebounce;
export { useDebouncedCallback, useImmediateDebounce, useDebouncedSearch };