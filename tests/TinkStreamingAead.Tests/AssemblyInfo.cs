using Xunit;

// Disable parallel test execution to prevent SynchronizationContext
// interference between tests on .NET Framework.
[assembly: CollectionBehavior(DisableTestParallelization = true)]
