package com.sentinelx.persistence.repository;

import com.sentinelx.persistence.entity.UserEntity;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;

public interface UserRepository extends JpaRepository<UserEntity, Long> {

    @EntityGraph(attributePaths = "role")
    Optional<UserEntity> findByUsername(String username);

    @EntityGraph(attributePaths = "role")
    Optional<UserEntity> findByEmail(String email);

    @Override
    @EntityGraph(attributePaths = "role")
    Optional<UserEntity> findById(Long id);

    @Override
    @EntityGraph(attributePaths = "role")
    List<UserEntity> findAll();
}
