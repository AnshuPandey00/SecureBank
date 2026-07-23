package com.securebank.service;

import com.securebank.domain.Transaction;
import com.securebank.repository.TransactionRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.util.List;

@Service
public class TransactionService {

    @Autowired
    private TransactionRepository transactionRepository;

    @Autowired
    private AuthService authService;

    public List<Transaction> getAccountTransactions(Long accountId) {
        Long tenantId = authService.getCurrentTenantId();
        return transactionRepository.findAccountTransactionsByTenant(accountId, tenantId);
    }

    public Transaction getTransactionById(Long id) {
        // SECURE: only return the transaction if it belongs to the caller's tenant.
        Long tenantId = authService.getCurrentTenantId();
        Transaction transaction = transactionRepository.findById(id)
                .orElseThrow(() -> new RuntimeException("Transaction not found"));
        if (!tenantId.equals(transaction.getTenantId())) {
            throw new org.springframework.security.access.AccessDeniedException("Not authorized");
        }
        return transaction;
    }

    /**
     * SECURE: scoped to the caller's tenant (replaces the unfiltered findAll()).
     */
    public List<Transaction> getCurrentTenantTransactions() {
        Long tenantId = authService.getCurrentTenantId();
        return transactionRepository.findByTenantId(tenantId);
    }
}
