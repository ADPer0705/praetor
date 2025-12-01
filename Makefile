# Praetor Security Auditor - Makefile
# ====================================

.PHONY: help install lint test audit deploy-demo destroy-demo deploy clean

# Default target
help:
	@echo ""
	@echo "Praetor Security Auditor"
	@echo "========================"
	@echo ""
	@echo "Setup:"
	@echo "  make install        Install Python dependencies"
	@echo ""
	@echo "Development:"
	@echo "  make lint           Run linters (ruff, cfn-lint)"
	@echo "  make test           Run unit tests"
	@echo "  make audit          Run auditor locally"
	@echo ""
	@echo "Demo:"
	@echo "  make deploy-demo    Deploy vulnerable demo resources"
	@echo "  make destroy-demo   Tear down demo resources"
	@echo ""
	@echo "Production:"
	@echo "  make deploy         Deploy Praetor Lambda stack"
	@echo "  make clean          Remove build artifacts"
	@echo ""

# ============================================================================
# SETUP
# ============================================================================

install:
	pip install -r requirements.txt

# ============================================================================
# DEVELOPMENT
# ============================================================================

lint:
	@echo "==> Ruff (Python)"
	ruff check .
	@echo "==> CFN Lint (SAM templates)"
	cfn-lint template.yaml
	@echo "==> CFN Lint (Demo template)"
	cfn-lint demo-vulnerable.yaml

test:
	pytest tests/ -v

# Verify .env exists before running audit to avoid embarrassing demo failures
check-env:
	@if [ ! -f .env ]; then \
		echo "❌ ERROR: .env file not found!"; \
		echo "   Please create .env with your AWS credentials before running the audit."; \
		exit 1; \
	fi
	@echo "✅ Environment configuration found."

audit: check-env
	python auditor.py
	@echo ""
	@echo "🎉 Audit complete! Run 'make report' to view the security dashboard."

# Try to open the report in the default browser (works on WSL, Mac, Linux)
report:
	@echo "==> Opening report..."
	@if [ -f /tmp/praetor-report.html ]; then \
		if command -v wslview > /dev/null; then wslview /tmp/praetor-report.html; \
		elif command -v open > /dev/null; then open /tmp/praetor-report.html; \
		elif command -v xdg-open > /dev/null; then xdg-open /tmp/praetor-report.html; \
		else echo "⚠️  Could not detect web browser. Please open '/tmp/praetor-report.html' manually."; fi \
	; else \
		echo "❌ Report file not found at /tmp/praetor-report.html. Run 'make audit' first."; \
	fi

# ============================================================================
# DEMO INFRASTRUCTURE
# ============================================================================

deploy-demo:
	@echo "==> Deploying vulnerable demo resources..."
	sam deploy \
		--region us-east-1 \
		--template-file demo-vulnerable.yaml \
		--stack-name praetor-vulnerable-demo \
		--capabilities CAPABILITY_NAMED_IAM \
		--no-confirm-changeset \
		--no-fail-on-empty-changeset
	@echo ""
	@echo "Demo deployed. Run 'make audit' to scan for misconfigurations."

destroy-demo:
	@echo "==> Destroying demo resources..."
	@if command -v aws > /dev/null 2>&1; then \
		aws cloudformation delete-stack --stack-name praetor-vulnerable-demo --region us-east-1 && \
		aws cloudformation wait stack-delete-complete --stack-name praetor-vulnerable-demo --region us-east-1; \
	else \
		python3 -c "import boto3; cf = boto3.client('cloudformation', region_name='us-east-1'); cf.delete_stack(StackName='praetor-vulnerable-demo'); print('Stack deletion initiated. Waiting...'); waiter = cf.get_waiter('stack_delete_complete'); waiter.wait(StackName='praetor-vulnerable-demo')"; \
	fi
	@echo "Demo stack deleted."

# ============================================================================
# PRODUCTION DEPLOYMENT
# ============================================================================

deploy:
	sam build
	sam deploy

clean:
	rm -rf .aws-sam/
	rm -rf __pycache__/
	rm -rf .pytest_cache/
	rm -rf .ruff_cache/
	find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete 2>/dev/null || true
