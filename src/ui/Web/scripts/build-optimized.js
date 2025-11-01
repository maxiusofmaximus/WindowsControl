const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');

console.log('🚀 Starting optimized production build...\n');

// Performance tracking
const startTime = Date.now();

try {
  // 1. Clean previous build
  console.log('🧹 Cleaning previous build...');
  if (fs.existsSync('build')) {
    fs.rmSync('build', { recursive: true, force: true });
  }

  // 2. Type checking
  console.log('🔍 Running TypeScript type checking...');
  execSync('npm run type-check', { stdio: 'inherit' });

  // 3. Linting (with auto-fix)
  console.log('🔧 Running ESLint with auto-fix...');
  try {
    execSync('npx eslint src --ext .ts,.tsx --fix', { stdio: 'inherit' });
  } catch (error) {
    console.warn('⚠️  Some linting issues found, continuing build...');
  }

  // 4. Run tests
  console.log('🧪 Running tests...');
  execSync('npm test -- --watchAll=false --coverage --passWithNoTests', { stdio: 'inherit' });

  // 5. Build for production
  console.log('📦 Building for production...');
  execSync('npm run build', { stdio: 'inherit' });

  // 6. Analyze bundle size
  console.log('📊 Analyzing bundle size...');
  const buildDir = path.join(__dirname, '..', 'build');
  const staticDir = path.join(buildDir, 'static');
  
  let totalSize = 0;
  let jsSize = 0;
  let cssSize = 0;
  
  if (fs.existsSync(staticDir)) {
    const jsDir = path.join(staticDir, 'js');
    const cssDir = path.join(staticDir, 'css');
    
    if (fs.existsSync(jsDir)) {
      const jsFiles = fs.readdirSync(jsDir);
      jsFiles.forEach(file => {
        const filePath = path.join(jsDir, file);
        const stats = fs.statSync(filePath);
        jsSize += stats.size;
        totalSize += stats.size;
      });
    }
    
    if (fs.existsSync(cssDir)) {
      const cssFiles = fs.readdirSync(cssDir);
      cssFiles.forEach(file => {
        const filePath = path.join(cssDir, file);
        const stats = fs.statSync(filePath);
        cssSize += stats.size;
        totalSize += stats.size;
      });
    }
    
    console.log('\n📈 Bundle Analysis:');
    console.log(`   JavaScript: ${(jsSize / 1024).toFixed(2)} KB`);
    console.log(`   CSS: ${(cssSize / 1024).toFixed(2)} KB`);
    console.log(`   Total: ${(totalSize / 1024).toFixed(2)} KB`);
    
    // Performance recommendations
    if (totalSize > 500 * 1024) {
      console.log('\n⚠️  Bundle size is large (>500KB). Consider:');
      console.log('   - Code splitting');
      console.log('   - Lazy loading components');
      console.log('   - Tree shaking optimization');
    } else {
      console.log('\n✅ Bundle size is optimal!');
    }
  }

  // 7. Generate build report
  const endTime = Date.now();
  const buildTime = (endTime - startTime) / 1000;
  
  const report = {
    timestamp: new Date().toISOString(),
    buildTime: `${buildTime.toFixed(2)}s`,
    success: true,
    bundleSize: {
      js: jsSize ? `${(jsSize / 1024).toFixed(2)} KB` : 'N/A',
      css: cssSize ? `${(cssSize / 1024).toFixed(2)} KB` : 'N/A',
      total: totalSize ? `${(totalSize / 1024).toFixed(2)} KB` : 'N/A'
    }
  };
  
  fs.writeFileSync(
    path.join(buildDir, 'build-report.json'),
    JSON.stringify(report, null, 2)
  );
  
  console.log(`\n✅ Build completed successfully in ${buildTime.toFixed(2)}s`);
  console.log(`📄 Build report saved to build/build-report.json`);

} catch (error) {
  console.error('\n❌ Build failed:', error.message);
  process.exit(1);
}