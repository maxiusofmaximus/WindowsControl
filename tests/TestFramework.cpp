#include "TestFramework.h"
#include <algorithm>
#include <thread>
#include <future>
#include <fstream>
#include <iomanip>
#include <random>
#include <filesystem>
#include <ctime>

#ifdef _WIN32
#include <windows.h>
#include <psapi.h>
#else
#include <sys/resource.h>
#endif

namespace WindowsControl {
namespace Testing {

// Exception class for test failures
class TestFailureException : public std::exception {
public:
    TestFailureException(const std::string& message) : m_message(message) {}
    const char* what() const noexcept override { return m_message.c_str(); }

private:
    std::string m_message;
};

// TestAssertions implementation
void TestAssertions::AssertTrue(bool condition, const std::string& message) {
    if (!condition) {
        throw TestFailureException("Assertion failed: " + message);
    }
}

void TestAssertions::AssertFalse(bool condition, const std::string& message) {
    if (condition) {
        throw TestFailureException("Assertion failed: " + message);
    }
}

void TestAssertions::AssertEquals(const std::string& expected, const std::string& actual, const std::string& message) {
    if (expected != actual) {
        throw TestFailureException("Assertion failed: " + message + 
                                 " (expected: '" + expected + "', actual: '" + actual + "')");
    }
}

void TestAssertions::AssertNotEquals(const std::string& expected, const std::string& actual, const std::string& message) {
    if (expected == actual) {
        throw TestFailureException("Assertion failed: " + message + 
                                 " (values should not be equal: '" + expected + "')");
    }
}

void TestAssertions::AssertNull(void* ptr, const std::string& message) {
    if (ptr != nullptr) {
        throw TestFailureException("Assertion failed: " + message);
    }
}

void TestAssertions::AssertNotNull(void* ptr, const std::string& message) {
    if (ptr == nullptr) {
        throw TestFailureException("Assertion failed: " + message);
    }
}

void TestAssertions::AssertThrows(std::function<void()> func, const std::string& message) {
    bool threw = false;
    try {
        func();
    } catch (...) {
        threw = true;
    }
    
    if (!threw) {
        throw TestFailureException("Assertion failed: " + message + " (expected exception was not thrown)");
    }
}

void TestAssertions::AssertNoThrow(std::function<void()> func, const std::string& message) {
    try {
        func();
    } catch (const std::exception& e) {
        throw TestFailureException("Assertion failed: " + message + " (unexpected exception: " + e.what() + ")");
    } catch (...) {
        throw TestFailureException("Assertion failed: " + message + " (unexpected unknown exception)");
    }
}

void TestAssertions::AssertGreaterThan(double actual, double expected, const std::string& message) {
    if (actual <= expected) {
        throw TestFailureException("Assertion failed: " + message + 
                                 " (actual: " + std::to_string(actual) + 
                                 ", expected greater than: " + std::to_string(expected) + ")");
    }
}

void TestAssertions::AssertLessThan(double actual, double expected, const std::string& message) {
    if (actual >= expected) {
        throw TestFailureException("Assertion failed: " + message + 
                                 " (actual: " + std::to_string(actual) + 
                                 ", expected less than: " + std::to_string(expected) + ")");
    }
}

void TestAssertions::AssertContains(const std::string& haystack, const std::string& needle, const std::string& message) {
    if (haystack.find(needle) == std::string::npos) {
        throw TestFailureException("Assertion failed: " + message + 
                                 " ('" + haystack + "' does not contain '" + needle + "')");
    }
}

void TestAssertions::Fail(const std::string& message) {
    throw TestFailureException("Test failed: " + message);
}

// TestCase implementation
TestCase::TestCase(const std::string& name, TestCategory category, TestSeverity severity)
    : m_name(name), m_category(category), m_severity(severity) {
}

TestResult TestCase::Execute(const TestContext& context) {
    auto start_time = GetCurrentTimeMs();
    
    try {
        LogInfo("Starting test: " + m_name);
        
        // Setup phase
        SetUp();
        
        // Execute the test with timeout
        ExecuteWithTimeout();
        
        // Teardown phase
        if (m_cleanup_required) {
            TearDown();
        }
        
        m_result = TestResult::PASSED;
        LogInfo("Test passed: " + m_name);
        
    } catch (const TestFailureException& e) {
        m_result = TestResult::FAILED;
        m_error_message = e.what();
        LogError("Test failed: " + m_name + " - " + m_error_message);
        
        if (m_cleanup_required) {
            try {
                TearDown();
            } catch (...) {
                LogWarning("Cleanup failed for test: " + m_name);
            }
        }
        
    } catch (const std::exception& e) {
        m_result = TestResult::ERROR;
        m_error_message = "Unexpected exception: " + std::string(e.what());
        LogError("Test error: " + m_name + " - " + m_error_message);
        
        if (m_cleanup_required) {
            try {
                TearDown();
            } catch (...) {
                LogWarning("Cleanup failed for test: " + m_name);
            }
        }
        
    } catch (...) {
        m_result = TestResult::ERROR;
        m_error_message = "Unknown exception occurred";
        LogError("Test error: " + m_name + " - " + m_error_message);
        
        if (m_cleanup_required) {
            try {
                TearDown();
            } catch (...) {
                LogWarning("Cleanup failed for test: " + m_name);
            }
        }
    }
    
    m_execution_time_ms = GetCurrentTimeMs() - start_time;
    return m_result;
}

void TestCase::Skip(const std::string& reason) {
    m_result = TestResult::SKIPPED;
    m_error_message = reason;
    LogInfo("Test skipped: " + m_name + " - " + reason);
}

void TestCase::MarkAsFailed(const std::string& reason) {
    m_result = TestResult::FAILED;
    m_error_message = reason;
}

void TestCase::AddParameter(const std::string& key, const std::string& value) {
    m_parameters[key] = value;
}

void TestCase::LogInfo(const std::string& message) {
    std::cout << "[INFO] [" << m_name << "] " << message << std::endl;
}

void TestCase::LogWarning(const std::string& message) {
    std::cout << "[WARN] [" << m_name << "] " << message << std::endl;
}

void TestCase::LogError(const std::string& message) {
    std::cerr << "[ERROR] [" << m_name << "] " << message << std::endl;
}

void TestCase::LogDebug(const std::string& message) {
    std::cout << "[DEBUG] [" << m_name << "] " << message << std::endl;
}

void TestCase::ExecuteWithTimeout() {
    std::promise<void> promise;
    std::future<void> future = promise.get_future();
    
    std::thread test_thread([this, &promise]() {
        try {
            Run();
            promise.set_value();
        } catch (...) {
            promise.set_exception(std::current_exception());
        }
    });
    
    if (future.wait_for(std::chrono::milliseconds(m_timeout_ms)) == std::future_status::timeout) {
        test_thread.detach(); // Let it finish on its own
        throw TestFailureException("Test timed out after " + std::to_string(m_timeout_ms) + "ms");
    }
    
    test_thread.join();
    future.get(); // Re-throw any exception from the test thread
}

uint64_t TestCase::GetCurrentTimeMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}

// TestSuite implementation
TestSuite::TestSuite(const std::string& name, const std::string& description)
    : m_name(name), m_description(description) {
}

void TestSuite::AddTest(std::shared_ptr<TestCase> test) {
    std::lock_guard<std::mutex> lock(m_tests_mutex);
    m_tests.push_back(test);
}

void TestSuite::AddTest(std::unique_ptr<TestCase> test) {
    std::lock_guard<std::mutex> lock(m_tests_mutex);
    m_tests.push_back(std::shared_ptr<TestCase>(test.release()));
}

void TestSuite::RemoveTest(const std::string& test_name) {
    std::lock_guard<std::mutex> lock(m_tests_mutex);
    m_tests.erase(
        std::remove_if(m_tests.begin(), m_tests.end(),
            [&test_name](const std::shared_ptr<TestCase>& test) {
                return test->GetName() == test_name;
            }),
        m_tests.end());
}

void TestSuite::ClearTests() {
    std::lock_guard<std::mutex> lock(m_tests_mutex);
    m_tests.clear();
}

TestStatistics TestSuite::RunAllTests(TestMode mode) {
    LogSuiteInfo("Starting test suite: " + m_name);
    
    SetUpSuite();
    
    TestStatistics stats;
    stats.start_time = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    
    if (mode == TestMode::PARALLEL && m_parallel_execution) {
        stats = ExecuteTestsInParallel(m_tests);
    } else {
        stats = ExecuteTestsSequentially(m_tests);
    }
    
    stats.end_time = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    stats.total_execution_time_ms = stats.end_time - stats.start_time;
    stats.CalculateSuccessRate();
    
    TearDownSuite();
    
    m_last_statistics = stats;
    
    LogSuiteInfo("Test suite completed: " + m_name + 
                " (Passed: " + std::to_string(stats.passed_tests) + 
                "/" + std::to_string(stats.total_tests) + 
                ", Success Rate: " + std::to_string(stats.success_rate) + "%)");
    
    return stats;
}

TestStatistics TestSuite::RunTestsByCategory(TestCategory category, TestMode mode) {
    auto filtered_tests = FilterTestsByCategory(category);
    
    if (mode == TestMode::PARALLEL && m_parallel_execution) {
        return ExecuteTestsInParallel(filtered_tests);
    } else {
        return ExecuteTestsSequentially(filtered_tests);
    }
}

TestStatistics TestSuite::RunTestsBySeverity(TestSeverity severity, TestMode mode) {
    auto filtered_tests = FilterTestsBySeverity(severity);
    
    if (mode == TestMode::PARALLEL && m_parallel_execution) {
        return ExecuteTestsInParallel(filtered_tests);
    } else {
        return ExecuteTestsSequentially(filtered_tests);
    }
}

TestStatistics TestSuite::RunTestByName(const std::string& test_name) {
    TestStatistics stats;
    
    for (const auto& test : m_tests) {
        if (test->GetName() == test_name) {
            stats.total_tests = 1;
            TestResult result = test->Execute();
            
            switch (result) {
                case TestResult::PASSED:
                    stats.passed_tests = 1;
                    break;
                case TestResult::FAILED:
                    stats.failed_tests = 1;
                    break;
                case TestResult::SKIPPED:
                    stats.skipped_tests = 1;
                    break;
                case TestResult::ERROR:
                    stats.error_tests = 1;
                    break;
            }
            
            stats.total_execution_time_ms = test->GetExecutionTime();
            stats.CalculateSuccessRate();
            break;
        }
    }
    
    return stats;
}

std::vector<std::string> TestSuite::GetTestNames() const {
    std::vector<std::string> names;
    for (const auto& test : m_tests) {
        names.push_back(test->GetName());
    }
    return names;
}

void TestSuite::LogSuiteInfo(const std::string& message) {
    std::cout << "[SUITE INFO] [" << m_name << "] " << message << std::endl;
}

void TestSuite::LogSuiteWarning(const std::string& message) {
    std::cout << "[SUITE WARN] [" << m_name << "] " << message << std::endl;
}

void TestSuite::LogSuiteError(const std::string& message) {
    std::cerr << "[SUITE ERROR] [" << m_name << "] " << message << std::endl;
}

TestStatistics TestSuite::ExecuteTestsSequentially(const std::vector<std::shared_ptr<TestCase>>& tests) {
    TestStatistics stats;
    stats.total_tests = tests.size();
    
    for (const auto& test : tests) {
        TestResult result = test->Execute();
        
        switch (result) {
            case TestResult::PASSED:
                stats.passed_tests++;
                break;
            case TestResult::FAILED:
                stats.failed_tests++;
                break;
            case TestResult::SKIPPED:
                stats.skipped_tests++;
                break;
            case TestResult::ERROR:
                stats.error_tests++;
                break;
        }
        
        stats.total_execution_time_ms += test->GetExecutionTime();
    }
    
    return stats;
}

TestStatistics TestSuite::ExecuteTestsInParallel(const std::vector<std::shared_ptr<TestCase>>& tests) {
    TestStatistics stats;
    stats.total_tests = tests.size();
    
    std::vector<std::future<TestResult>> futures;
    std::vector<std::shared_ptr<TestCase>> test_refs;
    
    // Launch tests in batches to respect max parallel limit
    size_t batch_size = std::min(static_cast<size_t>(m_max_parallel_tests), tests.size());
    
    for (size_t i = 0; i < tests.size(); i += batch_size) {
        size_t end = std::min(i + batch_size, tests.size());
        
        futures.clear();
        test_refs.clear();
        
        for (size_t j = i; j < end; ++j) {
            test_refs.push_back(tests[j]);
            futures.push_back(std::async(std::launch::async, [&tests, j]() {
                return tests[j]->Execute();
            }));
        }
        
        // Wait for batch to complete
        for (size_t j = 0; j < futures.size(); ++j) {
            TestResult result = futures[j].get();
            
            switch (result) {
                case TestResult::PASSED:
                    stats.passed_tests++;
                    break;
                case TestResult::FAILED:
                    stats.failed_tests++;
                    break;
                case TestResult::SKIPPED:
                    stats.skipped_tests++;
                    break;
                case TestResult::ERROR:
                    stats.error_tests++;
                    break;
            }
            
            stats.total_execution_time_ms += test_refs[j]->GetExecutionTime();
        }
    }
    
    return stats;
}

std::vector<std::shared_ptr<TestCase>> TestSuite::FilterTestsByCategory(TestCategory category) {
    std::vector<std::shared_ptr<TestCase>> filtered;
    
    for (const auto& test : m_tests) {
        if (test->GetCategory() == category) {
            filtered.push_back(test);
        }
    }
    
    return filtered;
}

std::vector<std::shared_ptr<TestCase>> TestSuite::FilterTestsBySeverity(TestSeverity severity) {
    std::vector<std::shared_ptr<TestCase>> filtered;
    
    for (const auto& test : m_tests) {
        if (test->GetSeverity() == severity) {
            filtered.push_back(test);
        }
    }
    
    return filtered;
}

// TestRunner implementation
TestRunner::TestRunner() {
    InitializeOutputDirectory();
}

void TestRunner::AddSuite(std::shared_ptr<TestSuite> suite) {
    std::lock_guard<std::mutex> lock(m_suites_mutex);
    m_suites.push_back(suite);
}

void TestRunner::AddSuite(std::unique_ptr<TestSuite> suite) {
    std::lock_guard<std::mutex> lock(m_suites_mutex);
    m_suites.push_back(std::shared_ptr<TestSuite>(suite.release()));
}

void TestRunner::RemoveSuite(const std::string& suite_name) {
    std::lock_guard<std::mutex> lock(m_suites_mutex);
    m_suites.erase(
        std::remove_if(m_suites.begin(), m_suites.end(),
            [&suite_name](const std::shared_ptr<TestSuite>& suite) {
                return suite->GetName() == suite_name;
            }),
        m_suites.end());
}

void TestRunner::ClearSuites() {
    std::lock_guard<std::mutex> lock(m_suites_mutex);
    m_suites.clear();
}

TestStatistics TestRunner::RunAllSuites(TestMode mode) {
    LogRunnerInfo("Starting test runner with " + std::to_string(m_suites.size()) + " test suites");
    
    TestStatistics combined_stats;
    combined_stats.start_time = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    
    for (const auto& suite : m_suites) {
        LogRunnerInfo("Running suite: " + suite->GetName());
        
        TestStatistics suite_stats = suite->RunAllTests(mode);
        
        // Combine statistics
        combined_stats.total_tests += suite_stats.total_tests;
        combined_stats.passed_tests += suite_stats.passed_tests;
        combined_stats.failed_tests += suite_stats.failed_tests;
        combined_stats.skipped_tests += suite_stats.skipped_tests;
        combined_stats.error_tests += suite_stats.error_tests;
        combined_stats.total_execution_time_ms += suite_stats.total_execution_time_ms;
        
        if (!m_continue_on_failure && suite_stats.failed_tests > 0) {
            LogRunnerWarning("Stopping execution due to test failures in suite: " + suite->GetName());
            break;
        }
    }
    
    combined_stats.end_time = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    combined_stats.CalculateSuccessRate();
    
    m_last_statistics = combined_stats;
    
    LogRunnerInfo("Test runner completed. Total tests: " + std::to_string(combined_stats.total_tests) + 
                 ", Passed: " + std::to_string(combined_stats.passed_tests) + 
                 ", Failed: " + std::to_string(combined_stats.failed_tests) + 
                 ", Success Rate: " + std::to_string(combined_stats.success_rate) + "%");
    
    if (m_generate_reports) {
        GenerateHtmlReport(combined_stats);
        GenerateXmlReport(combined_stats);
        GenerateJsonReport(combined_stats);
        GenerateTextReport(combined_stats);
    }
    
    return combined_stats;
}

TestStatistics TestRunner::RunSuite(const std::string& suite_name, TestMode mode) {
    for (const auto& suite : m_suites) {
        if (suite->GetName() == suite_name) {
            return suite->RunAllTests(mode);
        }
    }
    
    LogRunnerError("Suite not found: " + suite_name);
    return TestStatistics{};
}

TestStatistics TestRunner::RunTestsByCategory(TestCategory category, TestMode mode) {
    TestStatistics combined_stats;
    
    for (const auto& suite : m_suites) {
        TestStatistics suite_stats = suite->RunTestsByCategory(category, mode);
        
        combined_stats.total_tests += suite_stats.total_tests;
        combined_stats.passed_tests += suite_stats.passed_tests;
        combined_stats.failed_tests += suite_stats.failed_tests;
        combined_stats.skipped_tests += suite_stats.skipped_tests;
        combined_stats.error_tests += suite_stats.error_tests;
        combined_stats.total_execution_time_ms += suite_stats.total_execution_time_ms;
    }
    
    combined_stats.CalculateSuccessRate();
    return combined_stats;
}

TestStatistics TestRunner::RunTestsBySeverity(TestSeverity severity, TestMode mode) {
    TestStatistics combined_stats;
    
    for (const auto& suite : m_suites) {
        TestStatistics suite_stats = suite->RunTestsBySeverity(severity, mode);
        
        combined_stats.total_tests += suite_stats.total_tests;
        combined_stats.passed_tests += suite_stats.passed_tests;
        combined_stats.failed_tests += suite_stats.failed_tests;
        combined_stats.skipped_tests += suite_stats.skipped_tests;
        combined_stats.error_tests += suite_stats.error_tests;
        combined_stats.total_execution_time_ms += suite_stats.total_execution_time_ms;
    }
    
    combined_stats.CalculateSuccessRate();
    return combined_stats;
}

std::vector<std::string> TestRunner::GetSuiteNames() const {
    std::vector<std::string> names;
    for (const auto& suite : m_suites) {
        names.push_back(suite->GetName());
    }
    return names;
}

void TestRunner::GenerateHtmlReport(const TestStatistics& stats, const std::string& filename) {
    std::string report_file = filename.empty() ? 
        m_output_directory + "/test_report_" + GetTimestamp() + ".html" : filename;
    
    std::ofstream file(report_file);
    if (!file.is_open()) {
        LogRunnerError("Failed to create HTML report: " + report_file);
        return;
    }
    
    file << "<!DOCTYPE html>\n<html>\n<head>\n";
    file << "<title>WindowsControl Security Suite - Test Report</title>\n";
    file << "<style>\n";
    file << "body { font-family: Arial, sans-serif; margin: 20px; }\n";
    file << ".header { background-color: #f0f0f0; padding: 20px; border-radius: 5px; }\n";
    file << ".stats { display: flex; justify-content: space-around; margin: 20px 0; }\n";
    file << ".stat-box { background-color: #e8f4f8; padding: 15px; border-radius: 5px; text-align: center; }\n";
    file << ".passed { background-color: #d4edda; }\n";
    file << ".failed { background-color: #f8d7da; }\n";
    file << ".skipped { background-color: #fff3cd; }\n";
    file << ".error { background-color: #f5c6cb; }\n";
    file << "</style>\n</head>\n<body>\n";
    
    file << "<div class='header'>\n";
    file << "<h1>WindowsControl Security Suite - Test Report</h1>\n";
    file << "<p>Generated: " << GetTimestamp() << "</p>\n";
    file << "<p>Execution Time: " << FormatDuration(stats.total_execution_time_ms) << "</p>\n";
    file << "</div>\n";
    
    file << "<div class='stats'>\n";
    file << "<div class='stat-box'><h3>Total Tests</h3><p>" << stats.total_tests << "</p></div>\n";
    file << "<div class='stat-box passed'><h3>Passed</h3><p>" << stats.passed_tests << "</p></div>\n";
    file << "<div class='stat-box failed'><h3>Failed</h3><p>" << stats.failed_tests << "</p></div>\n";
    file << "<div class='stat-box skipped'><h3>Skipped</h3><p>" << stats.skipped_tests << "</p></div>\n";
    file << "<div class='stat-box error'><h3>Errors</h3><p>" << stats.error_tests << "</p></div>\n";
    file << "<div class='stat-box'><h3>Success Rate</h3><p>" << std::fixed << std::setprecision(2) << stats.success_rate << "%</p></div>\n";
    file << "</div>\n";
    
    file << "</body>\n</html>\n";
    file.close();
    
    LogRunnerInfo("HTML report generated: " + report_file);
}

void TestRunner::GenerateXmlReport(const TestStatistics& stats, const std::string& filename) {
    std::string report_file = filename.empty() ? 
        m_output_directory + "/test_report_" + GetTimestamp() + ".xml" : filename;
    
    std::ofstream file(report_file);
    if (!file.is_open()) {
        LogRunnerError("Failed to create XML report: " + report_file);
        return;
    }
    
    file << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
    file << "<testsuites>\n";
    file << "  <testsuite name=\"WindowsControl Security Suite\" ";
    file << "tests=\"" << stats.total_tests << "\" ";
    file << "failures=\"" << stats.failed_tests << "\" ";
    file << "errors=\"" << stats.error_tests << "\" ";
    file << "skipped=\"" << stats.skipped_tests << "\" ";
    file << "time=\"" << (stats.total_execution_time_ms / 1000.0) << "\">\n";
    file << "  </testsuite>\n";
    file << "</testsuites>\n";
    
    file.close();
    LogRunnerInfo("XML report generated: " + report_file);
}

void TestRunner::GenerateJsonReport(const TestStatistics& stats, const std::string& filename) {
    std::string report_file = filename.empty() ? 
        m_output_directory + "/test_report_" + GetTimestamp() + ".json" : filename;
    
    std::ofstream file(report_file);
    if (!file.is_open()) {
        LogRunnerError("Failed to create JSON report: " + report_file);
        return;
    }
    
    file << "{\n";
    file << "  \"test_report\": {\n";
    file << "    \"timestamp\": \"" << GetTimestamp() << "\",\n";
    file << "    \"total_tests\": " << stats.total_tests << ",\n";
    file << "    \"passed_tests\": " << stats.passed_tests << ",\n";
    file << "    \"failed_tests\": " << stats.failed_tests << ",\n";
    file << "    \"skipped_tests\": " << stats.skipped_tests << ",\n";
    file << "    \"error_tests\": " << stats.error_tests << ",\n";
    file << "    \"success_rate\": " << stats.success_rate << ",\n";
    file << "    \"execution_time_ms\": " << stats.total_execution_time_ms << "\n";
    file << "  }\n";
    file << "}\n";
    
    file.close();
    LogRunnerInfo("JSON report generated: " + report_file);
}

void TestRunner::GenerateTextReport(const TestStatistics& stats, const std::string& filename) {
    std::string report_file = filename.empty() ? 
        m_output_directory + "/test_report_" + GetTimestamp() + ".txt" : filename;
    
    std::ofstream file(report_file);
    if (!file.is_open()) {
        LogRunnerError("Failed to create text report: " + report_file);
        return;
    }
    
    file << "WindowsControl Security Suite - Test Report\n";
    file << "==========================================\n\n";
    file << "Generated: " << GetTimestamp() << "\n";
    file << "Execution Time: " << FormatDuration(stats.total_execution_time_ms) << "\n\n";
    file << "Test Results:\n";
    file << "  Total Tests: " << stats.total_tests << "\n";
    file << "  Passed:      " << stats.passed_tests << "\n";
    file << "  Failed:      " << stats.failed_tests << "\n";
    file << "  Skipped:     " << stats.skipped_tests << "\n";
    file << "  Errors:      " << stats.error_tests << "\n";
    file << "  Success Rate: " << std::fixed << std::setprecision(2) << stats.success_rate << "%\n";
    
    file.close();
    LogRunnerInfo("Text report generated: " + report_file);
}

void TestRunner::InitializeOutputDirectory() {
    try {
        std::filesystem::create_directories(m_output_directory);
    } catch (const std::exception& e) {
        LogRunnerError("Failed to create output directory: " + std::string(e.what()));
    }
}

void TestRunner::LogRunnerInfo(const std::string& message) {
    std::cout << "[RUNNER INFO] " << message << std::endl;
}

void TestRunner::LogRunnerWarning(const std::string& message) {
    std::cout << "[RUNNER WARN] " << message << std::endl;
}

void TestRunner::LogRunnerError(const std::string& message) {
    std::cerr << "[RUNNER ERROR] " << message << std::endl;
}

std::string TestRunner::GetTimestamp() {
    auto now = std::chrono::system_clock::now();
    auto time_t = std::chrono::system_clock::to_time_t(now);
    
    std::stringstream ss;
    ss << std::put_time(std::localtime(&time_t), "%Y%m%d_%H%M%S");
    return ss.str();
}

std::string TestRunner::FormatDuration(uint64_t duration_ms) {
    uint64_t hours = duration_ms / 3600000;
    uint64_t minutes = (duration_ms % 3600000) / 60000;
    uint64_t seconds = (duration_ms % 60000) / 1000;
    uint64_t ms = duration_ms % 1000;
    
    std::stringstream ss;
    if (hours > 0) {
        ss << hours << "h ";
    }
    if (minutes > 0) {
        ss << minutes << "m ";
    }
    ss << seconds << "." << std::setfill('0') << std::setw(3) << ms << "s";
    
    return ss.str();
}

// PerformanceTest implementation
PerformanceTest::PerformanceTest(const std::string& name, uint64_t max_execution_time_ms)
    : TestCase(name, TestCategory::PERFORMANCE_TEST), m_max_execution_time_ms(max_execution_time_ms) {
}

void PerformanceTest::Run() {
    // Warmup iterations
    for (uint32_t i = 0; i < m_warmup_iterations; ++i) {
        RunPerformanceTest();
    }
    
    // Actual test iterations
    for (uint32_t i = 0; i < m_min_iterations; ++i) {
        StartTimer();
        RunPerformanceTest();
        StopTimer();
        
        uint64_t iteration_time = GetElapsedTime();
        RecordIteration(iteration_time);
        
        if (iteration_time > m_max_execution_time_ms) {
            throw TestFailureException("Performance test exceeded maximum execution time: " + 
                                     std::to_string(iteration_time) + "ms > " + 
                                     std::to_string(m_max_execution_time_ms) + "ms");
        }
    }
    
    // Calculate statistics
    if (!m_iteration_times.empty()) {
        uint64_t total_time = 0;
        uint64_t min_time = m_iteration_times[0];
        uint64_t max_time = m_iteration_times[0];
        
        for (uint64_t time : m_iteration_times) {
            total_time += time;
            min_time = std::min(min_time, time);
            max_time = std::max(max_time, time);
        }
        
        uint64_t avg_time = total_time / m_iteration_times.size();
        
        LogInfo("Performance statistics:");
        LogInfo("  Iterations: " + std::to_string(m_iteration_times.size()));
        LogInfo("  Average time: " + std::to_string(avg_time) + "ms");
        LogInfo("  Min time: " + std::to_string(min_time) + "ms");
        LogInfo("  Max time: " + std::to_string(max_time) + "ms");
        LogInfo("  Total time: " + std::to_string(total_time) + "ms");
    }
}

void PerformanceTest::StartTimer() {
    m_start_time = std::chrono::high_resolution_clock::now();
}

void PerformanceTest::StopTimer() {
    m_end_time = std::chrono::high_resolution_clock::now();
}

uint64_t PerformanceTest::GetElapsedTime() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(m_end_time - m_start_time).count();
}

void PerformanceTest::RecordIteration(uint64_t duration_ms) {
    m_iteration_times.push_back(duration_ms);
}

// MemoryLeakDetector implementation
bool MemoryLeakDetector::s_monitoring = false;
size_t MemoryLeakDetector::s_initial_memory = 0;
size_t MemoryLeakDetector::s_current_memory = 0;
std::vector<std::string> MemoryLeakDetector::s_leak_details;

void MemoryLeakDetector::StartMonitoring() {
    s_monitoring = true;
    s_initial_memory = GetCurrentMemoryUsage();
    s_current_memory = s_initial_memory;
    s_leak_details.clear();
}

void MemoryLeakDetector::StopMonitoring() {
    if (s_monitoring) {
        s_current_memory = GetCurrentMemoryUsage();
        s_monitoring = false;
    }
}

bool MemoryLeakDetector::HasMemoryLeaks() {
    return s_current_memory > s_initial_memory;
}

size_t MemoryLeakDetector::GetLeakCount() {
    return s_current_memory > s_initial_memory ? s_current_memory - s_initial_memory : 0;
}

std::vector<std::string> MemoryLeakDetector::GetLeakDetails() {
    return s_leak_details;
}

void MemoryLeakDetector::Reset() {
    s_monitoring = false;
    s_initial_memory = 0;
    s_current_memory = 0;
    s_leak_details.clear();
}

size_t MemoryLeakDetector::GetCurrentMemoryUsage() {
#ifdef _WIN32
    PROCESS_MEMORY_COUNTERS pmc;
    if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc))) {
        return pmc.WorkingSetSize;
    }
#else
    struct rusage usage;
    if (getrusage(RUSAGE_SELF, &usage) == 0) {
        return usage.ru_maxrss * 1024; // Convert KB to bytes
    }
#endif
    return 0;
}

// TestDataGenerator implementation
std::string TestDataGenerator::GenerateRandomString(size_t length) {
    static const char charset[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    static std::random_device rd;
    static std::mt19937 gen(rd());
    static std::uniform_int_distribution<> dis(0, sizeof(charset) - 2);
    
    std::string result;
    result.reserve(length);
    
    for (size_t i = 0; i < length; ++i) {
        result += charset[dis(gen)];
    }
    
    return result;
}

std::vector<uint8_t> TestDataGenerator::GenerateRandomBytes(size_t count) {
    static std::random_device rd;
    static std::mt19937 gen(rd());
    static std::uniform_int_distribution<> dis(0, 255);
    
    std::vector<uint8_t> result;
    result.reserve(count);
    
    for (size_t i = 0; i < count; ++i) {
        result.push_back(static_cast<uint8_t>(dis(gen)));
    }
    
    return result;
}

std::string TestDataGenerator::GenerateRandomIPAddress() {
    static std::random_device rd;
    static std::mt19937 gen(rd());
    static std::uniform_int_distribution<> dis(1, 254);
    
    return std::to_string(dis(gen)) + "." + 
           std::to_string(dis(gen)) + "." + 
           std::to_string(dis(gen)) + "." + 
           std::to_string(dis(gen));
}

uint16_t TestDataGenerator::GenerateRandomPort() {
    static std::random_device rd;
    static std::mt19937 gen(rd());
    static std::uniform_int_distribution<> dis(1024, 65535);
    
    return static_cast<uint16_t>(dis(gen));
}

std::string TestDataGenerator::GenerateRandomFilePath() {
    static const std::vector<std::string> directories = {
        "C:\\Windows\\System32",
        "C:\\Program Files",
        "C:\\Users\\Public",
        "C:\\Temp",
        "D:\\Data"
    };
    
    static const std::vector<std::string> extensions = {
        ".exe", ".dll", ".sys", ".txt", ".log", ".dat", ".tmp"
    };
    
    static std::random_device rd;
    static std::mt19937 gen(rd());
    static std::uniform_int_distribution<> dir_dis(0, directories.size() - 1);
    static std::uniform_int_distribution<> ext_dis(0, extensions.size() - 1);
    
    return directories[dir_dis(gen)] + "\\" + 
           GenerateRandomString(8) + 
           extensions[ext_dis(gen)];
}

std::string TestDataGenerator::GenerateRandomProcessName() {
    static const std::vector<std::string> process_names = {
        "notepad.exe", "calc.exe", "explorer.exe", "chrome.exe", 
        "firefox.exe", "winword.exe", "excel.exe", "powershell.exe"
    };
    
    static std::random_device rd;
    static std::mt19937 gen(rd());
    static std::uniform_int_distribution<> dis(0, process_names.size() - 1);
    
    return process_names[dis(gen)];
}

std::vector<std::string> TestDataGenerator::GenerateRandomStringList(size_t count, size_t string_length) {
    std::vector<std::string> result;
    result.reserve(count);
    
    for (size_t i = 0; i < count; ++i) {
        result.push_back(GenerateRandomString(string_length));
    }
    
    return result;
}

} // namespace Testing
} // namespace WindowsControl