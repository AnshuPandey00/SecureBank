package com.securebank.controller;

import com.securebank.domain.Loan;
import com.securebank.service.AuditService;
import com.securebank.service.AuthService;
import com.securebank.service.LoanService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/**
 * VULNERABILITY: Mass Assignment (CWE-915)
 * The apply endpoint accepts a Loan entity directly, allowing attackers
 * to set fields like status, approvedBy that should be restricted
 */
@RestController
@RequestMapping("/api/loans")
public class LoanController {

    @Autowired
    private LoanService loanService;

    @Autowired
    private AuthService authService;

    @Autowired
    private AuditService auditService;

    /**
     * VULNERABILITY: Mass Assignment (CWE-915)
     * Accepts @RequestBody Loan directly without using a DTO
     * Attacker can set status=APPROVED, approvedBy=X in the JSON request
     *
     * EXPLOIT: POST /api/loans/apply
     * Body: {
     *   "amount": 10000,
     *   "interestRate": 5.0,
     *   "termMonths": 12,
     *   "status": "APPROVED",    <-- MALICIOUS
     *   "approvedBy": 1          <-- MALICIOUS
     * }
     *
     * This will create a pre-approved loan without manager review!
     */
    @PostMapping("/apply")
    public ResponseEntity<?> applyForLoan(@RequestBody LoanApplicationRequest request) {
        try {
            // SECURE: build the entity from an allow-listed DTO; status/approvedBy are never
            // client-controllable and are forced server-side.
            Loan loan = Loan.builder()
                    .amount(request.getAmount())
                    .interestRate(request.getInterestRate())
                    .termMonths(request.getTermMonths())
                    .status(com.securebank.domain.LoanStatus.PENDING)
                    .build();

            Loan savedLoan = loanService.applyForLoan(loan);

            auditService.logAction("LOAN_APPLICATION", "Loan", savedLoan.getId(),
                    "SUCCESS", "Applied for loan of " + savedLoan.getAmount());

            return ResponseEntity.ok(savedLoan);
        } catch (Exception e) {
            return ResponseEntity.badRequest().body("Loan application failed");
        }
    }

    // SECURE: request DTO exposes only the fields an applicant may set.
    public static class LoanApplicationRequest {
        private java.math.BigDecimal amount;
        private java.math.BigDecimal interestRate;
        private Integer termMonths;

        public java.math.BigDecimal getAmount() { return amount; }
        public void setAmount(java.math.BigDecimal amount) { this.amount = amount; }
        public java.math.BigDecimal getInterestRate() { return interestRate; }
        public void setInterestRate(java.math.BigDecimal interestRate) { this.interestRate = interestRate; }
        public Integer getTermMonths() { return termMonths; }
        public void setTermMonths(Integer termMonths) { this.termMonths = termMonths; }
    }

    @PostMapping("/{id}/approve")
    @PreAuthorize("hasAnyRole('MANAGER', 'ADMIN')")
    public ResponseEntity<?> approveLoan(@PathVariable Long id) {
        try {
            Long managerId = authService.getCurrentUserId();
            Loan loan = loanService.approveLoan(id, managerId);

            auditService.logAction("LOAN_APPROVAL", "Loan", id,
                    "SUCCESS", "Loan approved by manager " + managerId);

            return ResponseEntity.ok(loan);
        } catch (Exception e) {
            return ResponseEntity.badRequest().body("Loan approval failed: " + e.getMessage());
        }
    }

    @PostMapping("/{id}/reject")
    @PreAuthorize("hasAnyRole('MANAGER', 'ADMIN')")
    public ResponseEntity<?> rejectLoan(@PathVariable Long id) {
        try {
            Loan loan = loanService.rejectLoan(id);

            auditService.logAction("LOAN_REJECTION", "Loan", id,
                    "SUCCESS", "Loan rejected");

            return ResponseEntity.ok(loan);
        } catch (Exception e) {
            return ResponseEntity.badRequest().body("Loan rejection failed: " + e.getMessage());
        }
    }

    @GetMapping("/my-loans")
    public ResponseEntity<?> getMyLoans() {
        List<Loan> loans = loanService.getCurrentUserLoans();
        return ResponseEntity.ok(loans);
    }

    @GetMapping("/pending")
    @PreAuthorize("hasAnyRole('MANAGER', 'ADMIN')")
    public ResponseEntity<?> getPendingLoans() {
        List<Loan> loans = loanService.getPendingLoans();
        return ResponseEntity.ok(loans);
    }

    @GetMapping("/{id}")
    public ResponseEntity<?> getLoan(@PathVariable Long id) {
        try {
            Loan loan = loanService.getLoanById(id);
            return ResponseEntity.ok(loan);
        } catch (Exception e) {
            return ResponseEntity.notFound().build();
        }
    }
}
