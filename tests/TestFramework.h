#pragma once

#include <string>
#include <vector>
#include <functional>
#include <memory>
#include <chrono>
#include <iostream>
#include <sstream>
#include <map>
#include <mutex>

namespace WindowsControl {
namespace Testing {

// Test result types
enum class TestResult {
    PASSED,
    FAILED,
    SKIPPED,
    ERROR
};

// Test severity levels
enum class TestSeverity {
    CRITICAL,
    HIGH,
    MEDIUM,
    LOW,
    INFO
};

// Test categories
enum class TestCategory {
    UNIT_TEST,
    INTEGRATION_TEST,
    PERFORMANCE_TEST,
    SECURITY_TEST,
    STRESS_TEST,
    REGRESSION_TEST
};

// Test execution mode
enum class TestMode {
    SEQUENTIAL,
    PARALLEL,
    ISOLATED
};

// Forward declarations
class TestCase;
class TestSuite;
class TestRunner;

// Test statistics structure
struct TestStatistics {
    uint32_t total_tests = 0;
    uint32_t passed_tests = 0;
    uint32_t failed_tests = 0;
    uint32_t skipped_tests = 0;
    uint32_t error_tests = 0;
    uint64_t total_execution_time_ms = 0;
    uint64_t start_time = 0;
    uint64_t end_time = 0;
    double success_rate = 0.0;
    
    void CalculateSuccessRate() {
        if (total_tests > 0) {
            success_rate = (static_cast<double>(passed_tests) / total_tests) * 100.0;
        }
    }
};

// Test execution context
struct TestContext {
    std::string test_name;
    std::string suite_name;
    TestCategory category;
    TestSeverity severity;
    std::map<std::string, std::string> parameters;
    std::map<std::string, std::string> environment;
    uint64_t timeout_ms = 30000; // 30 seconds default
    bool cleanup_required = true;
    std::string working_directory;
};

// Test assertion macros and functions
class TestAssertions {
public:
    static void AssertTrue(bool condition, const std::string& message = "");
    static void AssertFalse(bool condition, const std::string& message = "");
    static void AssertEquals(const std::string& expected, const std::string& actual, const std::string& message = "");
    static void AssertNotEquals(const std::string& expected, const std::string& actual, const std::string& message = "");
    static void AssertNull(void* ptr, const std::string& message = "");
    static void AssertNotNull(void* ptr, const std::string& message = "");
    static void AssertThrows(std::function<void()> func, const std::string& message = "");
    static void AssertNoThrow(std::function<void()> func, const std::string& message = "");
    static void AssertGreaterThan(double actual, double expected, const std::string& message = "");
    static void AssertLessThan(double actual, double expected, const std::string& message = "");
    static void AssertContains(const std::string& haystack, const std::string& needle, const std::string& message = "");
    static void Fail(const std::string& message = "Test failed");
};

// Test case class
class TestCase {
public:
    TestCase(const std::string& name, TestCategory category = TestCategory::UNIT_TEST, 
             TestSeverity severity = TestSeverity::MEDIUM);
    virtual ~TestCase() = default;

    // Test lifecycle methods
    virtual void SetUp() {}
    virtual void TearDown() {}
    virtual void Run() = 0;

    // Test information
    const std::string& GetName() const { return m_name; }
    TestCategory GetCategory() const { return m_category; }
    TestSeverity GetSeverity() const { return m_severity; }
    TestResult GetResult() const { return m_result; }
    const std::string& GetErrorMessage() const { return m_error_message; }
    uint64_t GetExecutionTime() const { return m_execution_time_ms; }

    // Test configuration
    void SetTimeout(uint64_t timeout_ms) { m_timeout_ms = timeout_ms; }
    void SetCleanupRequired(bool required) { m_cleanup_required = required; }
    void AddParameter(const std::string& key, const std::string& value);
    void SetWorkingDirectory(const std::string& directory) { m_working_directory = directory; }

    // Test execution
    TestResult Execute(const TestContext& context = TestContext{});
    void Skip(const std::string& reason = "");
    void MarkAsFailed(const std::string& reason);

protected:
    // Helper methods for test cases
    void LogInfo(const std::string& message);
    void LogWarning(const std::string& message);
    void LogError(const std::string& message);
    void LogDebug(const std::string& message);

private:
    std::string m_name;
    TestCategory m_category;
    TestSeverity m_severity;
    TestResult m_result = TestResult::SKIPPED;
    std::string m_error_message;
    uint64_t m_execution_time_ms = 0;
    uint64_t m_timeout_ms = 30000;
    bool m_cleanup_required = true;
    std::string m_working_directory;
    std::map<std::string, std::string> m_parameters;

    void ExecuteWithTimeout();
    uint64_t GetCurrentTimeMs();
};

// Test suite class
class TestSuite {
public:
    TestSuite(const std::string& name, const std::string& description = "");
    virtual ~TestSuite() = default;

    // Suite lifecycle
    virtual void SetUpSuite() {}
    virtual void TearDownSuite() {}

    // Test management
    void AddTest(std::shared_ptr<TestCase> test);
    void AddTest(std::unique_ptr<TestCase> test);
    void RemoveTest(const std::string& test_name);
    void ClearTests();

    // Suite execution
    TestStatistics RunAllTests(TestMode mode = TestMode::SEQUENTIAL);
    TestStatistics RunTestsByCategory(TestCategory category, TestMode mode = TestMode::SEQUENTIAL);
    TestStatistics RunTestsBySeverity(TestSeverity severity, TestMode mode = TestMode::SEQUENTIAL);
    TestStatistics RunTestByName(const std::string& test_name);

    // Suite information
    const std::string& GetName() const { return m_name; }
    const std::string& GetDescription() const { return m_description; }
    size_t GetTestCount() const { return m_tests.size(); }
    std::vector<std::string> GetTestNames() const;
    TestStatistics GetLastRunStatistics() const { return m_last_statistics; }

    // Configuration
    void SetParallelExecution(bool enabled) { m_parallel_execution = enabled; }
    void SetMaxParallelTests(uint32_t max_tests) { m_max_parallel_tests = max_tests; }
    void SetGlobalTimeout(uint64_t timeout_ms) { m_global_timeout_ms = timeout_ms; }

protected:
    void LogSuiteInfo(const std::string& message);
    void LogSuiteWarning(const std::string& message);
    void LogSuiteError(const std::string& message);

private:
    std::string m_name;
    std::string m_description;
    std::vector<std::shared_ptr<TestCase>> m_tests;
    TestStatistics m_last_statistics;
    bool m_parallel_execution = false;
    uint32_t m_max_parallel_tests = 4;
    uint64_t m_global_timeout_ms = 300000; // 5 minutes
    std::mutex m_tests_mutex;

    TestStatistics ExecuteTestsSequentially(const std::vector<std::shared_ptr<TestCase>>& tests);
    TestStatistics ExecuteTestsInParallel(const std::vector<std::shared_ptr<TestCase>>& tests);
    std::vector<std::shared_ptr<TestCase>> FilterTestsByCategory(TestCategory category);
    std::vector<std::shared_ptr<TestCase>> FilterTestsBySeverity(TestSeverity severity);
};

// Test runner class
class TestRunner {
public:
    TestRunner();
    ~TestRunner() = default;

    // Suite management
    void AddSuite(std::shared_ptr<TestSuite> suite);
    void AddSuite(std::unique_ptr<TestSuite> suite);
    void RemoveSuite(const std::string& suite_name);
    void ClearSuites();

    // Test execution
    TestStatistics RunAllSuites(TestMode mode = TestMode::SEQUENTIAL);
    TestStatistics RunSuite(const std::string& suite_name, TestMode mode = TestMode::SEQUENTIAL);
    TestStatistics RunTestsByCategory(TestCategory category, TestMode mode = TestMode::SEQUENTIAL);
    TestStatistics RunTestsBySeverity(TestSeverity severity, TestMode mode = TestMode::SEQUENTIAL);

    // Configuration
    void SetOutputDirectory(const std::string& directory) { m_output_directory = directory; }
    void SetVerboseOutput(bool enabled) { m_verbose_output = enabled; }
    void SetGenerateReports(bool enabled) { m_generate_reports = enabled; }
    void SetContinueOnFailure(bool enabled) { m_continue_on_failure = enabled; }
    void SetMaxRetries(uint32_t retries) { m_max_retries = retries; }

    // Reporting
    void GenerateHtmlReport(const TestStatistics& stats, const std::string& filename = "");
    void GenerateXmlReport(const TestStatistics& stats, const std::string& filename = "");
    void GenerateJsonReport(const TestStatistics& stats, const std::string& filename = "");
    void GenerateTextReport(const TestStatistics& stats, const std::string& filename = "");

    // Information
    size_t GetSuiteCount() const { return m_suites.size(); }
    std::vector<std::string> GetSuiteNames() const;
    TestStatistics GetLastRunStatistics() const { return m_last_statistics; }

private:
    std::vector<std::shared_ptr<TestSuite>> m_suites;
    TestStatistics m_last_statistics;
    std::string m_output_directory = "test_results";
    bool m_verbose_output = true;
    bool m_generate_reports = true;
    bool m_continue_on_failure = true;
    uint32_t m_max_retries = 0;
    std::mutex m_suites_mutex;

    void InitializeOutputDirectory();
    void LogRunnerInfo(const std::string& message);
    void LogRunnerWarning(const std::string& message);
    void LogRunnerError(const std::string& message);
    std::string GetTimestamp();
    std::string FormatDuration(uint64_t duration_ms);
};

// Utility classes for specific testing scenarios

// Mock object base class
class MockObject {
public:
    virtual ~MockObject() = default;
    
    void SetExpectedCalls(const std::string& method, uint32_t count) {
        m_expected_calls[method] = count;
    }
    
    void RecordCall(const std::string& method) {
        m_actual_calls[method]++;
    }
    
    bool VerifyExpectations() {
        for (const auto& pair : m_expected_calls) {
            if (m_actual_calls[pair.first] != pair.second) {
                return false;
            }
        }
        return true;
    }
    
    void Reset() {
        m_expected_calls.clear();
        m_actual_calls.clear();
    }

private:
    std::map<std::string, uint32_t> m_expected_calls;
    std::map<std::string, uint32_t> m_actual_calls;
};

// Performance test helper
class PerformanceTest : public TestCase {
public:
    PerformanceTest(const std::string& name, uint64_t max_execution_time_ms = 1000);
    
    void SetMaxExecutionTime(uint64_t max_time_ms) { m_max_execution_time_ms = max_time_ms; }
    void SetMinIterations(uint32_t iterations) { m_min_iterations = iterations; }
    void SetWarmupIterations(uint32_t iterations) { m_warmup_iterations = iterations; }
    
    virtual void RunPerformanceTest() = 0;
    
    void Run() override;

protected:
    void StartTimer();
    void StopTimer();
    uint64_t GetElapsedTime();
    void RecordIteration(uint64_t duration_ms);

private:
    uint64_t m_max_execution_time_ms;
    uint32_t m_min_iterations = 1;
    uint32_t m_warmup_iterations = 0;
    std::chrono::high_resolution_clock::time_point m_start_time;
    std::chrono::high_resolution_clock::time_point m_end_time;
    std::vector<uint64_t> m_iteration_times;
};

// Memory leak detection helper
class MemoryLeakDetector {
public:
    static void StartMonitoring();
    static void StopMonitoring();
    static bool HasMemoryLeaks();
    static size_t GetLeakCount();
    static std::vector<std::string> GetLeakDetails();
    static void Reset();

private:
    static bool s_monitoring;
    static size_t s_initial_memory;
    static size_t s_current_memory;
    static std::vector<std::string> s_leak_details;
};

// Test data generators
class TestDataGenerator {
public:
    static std::string GenerateRandomString(size_t length);
    static std::vector<uint8_t> GenerateRandomBytes(size_t count);
    static std::string GenerateRandomIPAddress();
    static uint16_t GenerateRandomPort();
    static std::string GenerateRandomFilePath();
    static std::string GenerateRandomProcessName();
    static std::vector<std::string> GenerateRandomStringList(size_t count, size_t string_length);
};

} // namespace Testing
} // namespace WindowsControl

// Convenience macros for test creation
#define DEFINE_TEST_CASE(class_name, test_name) \
    class class_name : public WindowsControl::Testing::TestCase { \
    public: \
        class_name() : TestCase(test_name) {} \
        void Run() override; \
    }; \
    void class_name::Run()

#define DEFINE_PERFORMANCE_TEST(class_name, test_name, max_time_ms) \
    class class_name : public WindowsControl::Testing::PerformanceTest { \
    public: \
        class_name() : PerformanceTest(test_name, max_time_ms) {} \
        void RunPerformanceTest() override; \
    }; \
    void class_name::RunPerformanceTest()

// Assertion macros
#define ASSERT_TRUE(condition) WindowsControl::Testing::TestAssertions::AssertTrue(condition, #condition)
#define ASSERT_FALSE(condition) WindowsControl::Testing::TestAssertions::AssertFalse(condition, #condition)
#define ASSERT_EQ(expected, actual) WindowsControl::Testing::TestAssertions::AssertEquals(std::to_string(expected), std::to_string(actual), #expected " == " #actual)
#define ASSERT_NE(expected, actual) WindowsControl::Testing::TestAssertions::AssertNotEquals(std::to_string(expected), std::to_string(actual), #expected " != " #actual)
#define ASSERT_NULL(ptr) WindowsControl::Testing::TestAssertions::AssertNull(ptr, #ptr " is null")
#define ASSERT_NOT_NULL(ptr) WindowsControl::Testing::TestAssertions::AssertNotNull(ptr, #ptr " is not null")
#define ASSERT_THROWS(func) WindowsControl::Testing::TestAssertions::AssertThrows(func, #func " throws exception")
#define ASSERT_NO_THROW(func) WindowsControl::Testing::TestAssertions::AssertNoThrow(func, #func " does not throw")
#define ASSERT_GT(actual, expected) WindowsControl::Testing::TestAssertions::AssertGreaterThan(actual, expected, #actual " > " #expected)
#define ASSERT_LT(actual, expected) WindowsControl::Testing::TestAssertions::AssertLessThan(actual, expected, #actual " < " #expected)
#define ASSERT_CONTAINS(haystack, needle) WindowsControl::Testing::TestAssertions::AssertContains(haystack, needle, #haystack " contains " #needle)
#define FAIL(message) WindowsControl::Testing::TestAssertions::Fail(message)