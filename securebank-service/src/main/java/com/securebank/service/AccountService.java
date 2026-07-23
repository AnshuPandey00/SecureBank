package com.securebank.service;

import com.securebank.domain.Account;
import com.securebank.domain.AccountStatus;
import com.securebank.domain.AccountType;
import com.securebank.repository.AccountRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.math.BigDecimal;
import java.security.SecureRandom;
import java.util.List;

@Service
public class AccountService {

    @Autowired
    private AccountRepository accountRepository;

    @Autowired
    private AuthService authService;

    // SECURE: cryptographically strong RNG for account numbers.
    private final SecureRandom random = new SecureRandom();

    @Transactional
    public Account createAccount(Long userId, AccountType accountType, Long tenantId) {
        String accountNumber = generateAccountNumber();

        Account account = Account.builder()
                .accountNumber(accountNumber)
                .userId(userId)
                .balance(BigDecimal.ZERO)
                .accountType(accountType)
                .status(AccountStatus.ACTIVE)
                .tenantId(tenantId)
                .build();

        return accountRepository.save(account);
    }

    /**
     * VULNERABILITY: Predictable Account Numbers (CWE-330)
     * Using Random instead of SecureRandom makes account numbers predictable
     * An attacker can predict future account numbers and perform attacks
     */
    private String generateAccountNumber() {
        long accountNumber = 1000000000L + (long)(random.nextDouble() * 9000000000L);
        return String.valueOf(accountNumber);
    }

    public Account getAccountById(Long id) {
        return accountRepository.findById(id)
                .orElseThrow(() -> new RuntimeException("Account not found with id: " + id));
    }

    public List<Account> getUserAccounts(Long userId) {
        return accountRepository.findByUserId(userId);
    }

    public List<Account> getCurrentUserAccounts() {
        Long userId = authService.getCurrentUserId();
        Long tenantId = authService.getCurrentTenantId();
        return accountRepository.findByUserIdAndTenantId(userId, tenantId);
    }

    /**
     * SECURE: scoped to the caller's tenant (replaces the unfiltered findAll()).
     */
    public List<Account> getAllAccounts() {
        return accountRepository.findByTenantId(authService.getCurrentTenantId());
    }

    @Transactional
    public Account updateBalance(Long accountId, BigDecimal newBalance) {
        Account account = getAccountById(accountId);
        account.setBalance(newBalance);
        return accountRepository.save(account);
    }
}
